// ChaffVault - Win32 + Direct3D 11 + Dear ImGui host.
#include "App.h"
#include "BuildInfo.h"
#include "Hardening.h"
#include "Platform.h"

#include "imgui.h"
#include "imgui_impl_win32.h"
#include "imgui_impl_dx11.h"

#include <algorithm>
#include <cmath>
#include <d3d11.h>
#include <objbase.h>
#include <shellapi.h>

#include <cstdlib>
#include <cwchar>
#include <filesystem>
#include <iterator>
#include <string>
#include <vector>

#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")

namespace {

ID3D11Device*           g_device = nullptr;
ID3D11DeviceContext*    g_context = nullptr;
IDXGISwapChain*         g_swapChain = nullptr;
ID3D11RenderTargetView* g_rtv = nullptr;
bool                    g_occluded = false;
UINT                    g_resizeW = 0, g_resizeH = 0;
std::vector<std::string> g_dropped;

// Clipboard hygiene: whatever this app copies stays out of clipboard history and cloud sync,
// and is wiped after 30 s unless the user copied something else in the meantime.
constexpr ULONGLONG kClipboardClearMs = 30000;
HWND      g_mainHwnd = nullptr;
DWORD     g_clipSequence = 0;
ULONGLONG g_clipTime = 0;

void SetClipboardHook(ImGuiContext*, const char* text)
{
    if (!hardening::CopyPrivateText(g_mainHwnd, text ? text : "")) return;
    g_clipSequence = ::GetClipboardSequenceNumber();
    g_clipTime = ::GetTickCount64();
}

// Every buffer Dear ImGui frees is wiped first: its text-edit state holds copies of what is typed
// in the password fields.
void* WipingAlloc(size_t size, void*)
{
    auto* p = static_cast<size_t*>(std::malloc(size + 16));
    if (!p) return nullptr;
    *p = size;
    return reinterpret_cast<char*>(p) + 16;
}

void WipingFree(void* ptr, void*)
{
    if (!ptr) return;
    char* base = static_cast<char*>(ptr) - 16;
    ::SecureZeroMemory(base, *reinterpret_cast<size_t*>(base) + 16);
    std::free(base);
}

void ClearOurClipboard(HWND hwnd, bool force)
{
    if (!g_clipTime) return;
    if (!force && ::GetTickCount64() - g_clipTime < kClipboardClearMs) return;
    if (::GetClipboardSequenceNumber() == g_clipSequence && ::OpenClipboard(hwnd)) {
        ::EmptyClipboard();
        ::CloseClipboard();
    }
    g_clipTime = 0;
}

void CreateRenderTarget()
{
    ID3D11Texture2D* back = nullptr;
    g_swapChain->GetBuffer(0, IID_PPV_ARGS(&back));
    if (back) {
        g_device->CreateRenderTargetView(back, nullptr, &g_rtv);
        back->Release();
    }
}

void CleanupRenderTarget()
{
    if (g_rtv) { g_rtv->Release(); g_rtv = nullptr; }
}

bool CreateDeviceD3D(HWND hwnd)
{
    DXGI_SWAP_CHAIN_DESC sd = {};
    sd.BufferCount = 2;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferDesc.RefreshRate.Numerator = 60;
    sd.BufferDesc.RefreshRate.Denominator = 1;
    sd.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = hwnd;
    sd.SampleDesc.Count = 1;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    const D3D_FEATURE_LEVEL levels[2] = { D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0 };
    D3D_FEATURE_LEVEL got;
    HRESULT hr = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, levels, 2,
                                               D3D11_SDK_VERSION, &sd, &g_swapChain, &g_device, &got, &g_context);
    if (hr == DXGI_ERROR_UNSUPPORTED)
        hr = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_WARP, nullptr, 0, levels, 2,
                                           D3D11_SDK_VERSION, &sd, &g_swapChain, &g_device, &got, &g_context);
    if (hr != S_OK) return false;
    CreateRenderTarget();
    return true;
}

void CleanupDeviceD3D()
{
    CleanupRenderTarget();
    if (g_swapChain) { g_swapChain->Release(); g_swapChain = nullptr; }
    if (g_context) { g_context->Release(); g_context = nullptr; }
    if (g_device) { g_device->Release(); g_device = nullptr; }
}

ImFont* LoadSystemFont(const wchar_t* fileName)
{
    wchar_t dir[MAX_PATH] = {};
    if (!::GetWindowsDirectoryW(dir, MAX_PATH)) return nullptr;
    const std::filesystem::path p = std::filesystem::path(dir) / L"Fonts" / fileName;
    std::error_code ec;
    if (!std::filesystem::exists(p, ec)) return nullptr;
    return ImGui::GetIO().Fonts->AddFontFromFileTTF(platform::WideToUtf8(p.wstring()).c_str());
}

void ApplyStyle(float scale)
{
    ImGui::StyleColorsLight();
    ImGuiStyle& style = ImGui::GetStyle();
    style.FontSizeBase = 16.0f;
    style.WindowRounding = 0.0f;
    style.FrameRounding = 3.0f;
    style.GrabRounding = 3.0f;
    style.TabRounding = 3.0f;
    style.FrameBorderSize = 1.0f;
    style.WindowPadding = ImVec2(12, 10);
    style.ItemSpacing = ImVec2(8, 6);
    style.Colors[ImGuiCol_WindowBg] = ImVec4(0.94f, 0.94f, 0.93f, 1.0f);
    style.ScaleAllSizes(scale);
    style.FontScaleDpi = scale;
    // Never a scrollbar: pages size the window to their content (FitWindowToContent). Should anything
    // still overflow, it has no visible scrollbar (the mouse wheel still scrolls it).
    style.ScrollbarSize = 0.0f;
}

// Sizes the window to the page: when the height the page needs changes (another page, Advanced options,
// a section opened), the client area becomes that height, but never less than the starting size and never
// more than the monitor's work area. That height is also the minimum the user can resize the window to,
// so the content always fits and no scrollbar is ever needed.
UINT g_minWindowH = 0;
UINT g_minWindowW = 0;

// Widens the window when the page needs more width than it has (a long passphrase: App::NeededWidth),
// within the work area, and makes that width the minimum. It never narrows the window by itself.
void FitWindowWidth(HWND hwnd, float neededClient)
{
    if (::IsIconic(hwnd)) return;
    RECT wr, cr;
    ::GetWindowRect(hwnd, &wr);
    ::GetClientRect(hwnd, &cr);
    const int clientW = cr.right - cr.left;
    const int frameW = (wr.right - wr.left) - clientW;
    const int need = (int)std::ceil(neededClient);
    g_minWindowW = need > 0 ? (UINT)(need + frameW) : 0;
    if (need <= clientW || ::IsZoomed(hwnd)) return;
    MONITORINFO mi{ sizeof(mi) };
    ::GetMonitorInfoW(::MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &mi);
    const int width = std::min(need + frameW, (int)(mi.rcWork.right - mi.rcWork.left));
    if (width <= wr.right - wr.left) return;
    int left = wr.left;
    if (left + width > mi.rcWork.right) left = std::max((int)mi.rcWork.left, (int)mi.rcWork.right - width);
    ::SetWindowPos(hwnd, nullptr, left, wr.top, width, wr.bottom - wr.top, SWP_NOZORDER | SWP_NOACTIVATE);
}

void FitWindowToContent(HWND hwnd, float neededClient)
{
    static int baseClientH = 0;
    static int lastNeed = -1;
    if (neededClient <= 0.0f || ::IsIconic(hwnd)) return;
    RECT wr, cr;
    ::GetWindowRect(hwnd, &wr);
    ::GetClientRect(hwnd, &cr);
    const int clientH = cr.bottom - cr.top;
    if (baseClientH == 0) baseClientH = clientH;
    const int frameH = (wr.bottom - wr.top) - clientH;
    const int need = (int)std::ceil(neededClient);
    g_minWindowH = (UINT)(need + frameH);
    if (::IsZoomed(hwnd)) { lastNeed = need; return; }

    int target = clientH;
    if (need != lastNeed) target = std::max(need, baseClientH);   // the page changed: follow it
    else if (clientH < need) target = need;                        // never smaller than the content
    lastNeed = need;
    if (target == clientH) return;

    MONITORINFO mi{ sizeof(mi) };
    ::GetMonitorInfoW(::MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST), &mi);
    const int height = std::min(target + frameH, (int)(mi.rcWork.bottom - mi.rcWork.top));
    if (height == wr.bottom - wr.top) return;
    int top = wr.top;
    if (top + height > mi.rcWork.bottom) top = std::max((int)mi.rcWork.top, (int)mi.rcWork.bottom - height);
    ::SetWindowPos(hwnd, nullptr, wr.left, top, wr.right - wr.left, height, SWP_NOZORDER | SWP_NOACTIVATE);
}

} // namespace

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

static App* g_app = nullptr;   // for closing with volumes open, and the end of the session

static LRESULT WINAPI WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    if (ImGui_ImplWin32_WndProcHandler(hWnd, msg, wParam, lParam)) return true;

    switch (msg) {
    case WM_SIZE:
        if (wParam == SIZE_MINIMIZED) return 0;
        g_resizeW = (UINT)LOWORD(lParam);
        g_resizeH = (UINT)HIWORD(lParam);
        return 0;
    case WM_GETMINMAXINFO: {
        auto* mmi = reinterpret_cast<MINMAXINFO*>(lParam);
        const float s = ImGui_ImplWin32_GetDpiScaleForHwnd(hWnd);
        mmi->ptMinTrackSize.x = (LONG)(720 * s);
        mmi->ptMinTrackSize.y = (LONG)(560 * s);
        // Not smaller than the current page needs (FitWindowToContent), within the work area.
        MONITORINFO mi{ sizeof(mi) };
        if (g_minWindowH && ::GetMonitorInfoW(::MonitorFromWindow(hWnd, MONITOR_DEFAULTTONEAREST), &mi))
            mmi->ptMinTrackSize.y = std::max(mmi->ptMinTrackSize.y,
                                             std::min((LONG)g_minWindowH, mi.rcWork.bottom - mi.rcWork.top));
        if (g_minWindowW && ::GetMonitorInfoW(::MonitorFromWindow(hWnd, MONITOR_DEFAULTTONEAREST), &mi))
            mmi->ptMinTrackSize.x = std::max(mmi->ptMinTrackSize.x,
                                             std::min((LONG)g_minWindowW, mi.rcWork.right - mi.rcWork.left));
        return 0;
    }
    case WM_DROPFILES: {
        HDROP drop = reinterpret_cast<HDROP>(wParam);
        wchar_t path[32768];
        if (::DragQueryFileW(drop, 0, path, (UINT)std::size(path)))
            g_dropped.push_back(platform::WideToUtf8(path));
        ::DragFinish(drop);
        return 0;
    }
    case WM_SYSCOMMAND:
        if ((wParam & 0xfff0) == SC_KEYMENU) return 0;
        break;
    case WM_CLOSE:
        if (g_app && !g_app->MayClose()) return 0;   // it asks first, then quits (QuitRequested)
        break;
    case WM_ENDSESSION:
        if (wParam && g_app) g_app->LockAllVolumes();   // logging off or shutting down: save and lock now
        return 0;
    case WM_DESTROY:
        ::PostQuitMessage(0);
        return 0;
    }
    return ::DefWindowProcW(hWnd, msg, wParam, lParam);
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR cmdLine, int)
{
    hardening::HardenProcess();
    // The elevated helper of the Volumes page: "--drive-handle E: <pid>" opens and locks a drive and
    // passes it to the app that started it (Drives.h). No window.
    {
        int argc = 0;
        LPWSTR* argv = ::CommandLineToArgvW(::GetCommandLineW(), &argc);
        const bool helper = argv && (argc == 4 || (argc == 5 && std::wcscmp(argv[4], L"erase") == 0)) &&
                            std::wcscmp(argv[1], L"--drive-handle") == 0;
        int code = 0;
        if (helper) code = chaff::volume::DriveHandleHelperMain(platform::WideToUtf8(argv[2]), platform::WideToUtf8(argv[3]),
                                                                argc == 5);
        if (argv) ::LocalFree(argv);
        if (helper) return code;
    }
    // --allow-capture: start with screen-capture protection off (for screenshots and tutorials).
    const bool allowCapture = cmdLine && std::wcsstr(cmdLine, L"--allow-capture") != nullptr;
    ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    ::HeapSetInformation(nullptr, HeapEnableTerminationOnCorruption, nullptr, 0);

    ImGui_ImplWin32_EnableDpiAwareness();
    const float scale = ImGui_ImplWin32_GetDpiScaleForMonitor(::MonitorFromPoint(POINT{ 0, 0 }, MONITOR_DEFAULTTOPRIMARY));

    WNDCLASSEXW wc = { sizeof(wc), CS_CLASSDC, WndProc, 0L, 0L, hInstance,
                       ::LoadIconW(hInstance, MAKEINTRESOURCEW(1)), ::LoadCursorW(nullptr, IDC_ARROW),
                       nullptr, nullptr, L"ChaffVaultWnd", nullptr };
    ::RegisterClassExW(&wc);
    HWND hwnd = ::CreateWindowW(wc.lpszClassName, L"ChaffVault " CHAFFVAULT_VERSION_W,
                                WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT,
                                (int)(900 * scale), (int)(720 * scale), nullptr, nullptr, hInstance, nullptr);

    if (!CreateDeviceD3D(hwnd)) {
        CleanupDeviceD3D();
        ::UnregisterClassW(wc.lpszClassName, hInstance);
        ::MessageBoxW(nullptr, L"Direct3D 11 is not available.", L"ChaffVault", MB_ICONERROR);
        return 1;
    }

    g_mainHwnd = hwnd;
    hardening::SetCaptureProtection(hwnd, !allowCapture);
    ::DragAcceptFiles(hwnd, TRUE);
    ::ShowWindow(hwnd, SW_SHOWDEFAULT);
    ::UpdateWindow(hwnd);

    IMGUI_CHECKVERSION();
    ImGui::SetAllocatorFunctions(WipingAlloc, WipingFree);
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr;   // portable: no .ini files
    io.LogFilename = nullptr;
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;

    ApplyStyle(scale);
    ImGui_ImplWin32_Init(hwnd);
    ImGui::GetPlatformIO().Platform_OpenInShellFn = [](ImGuiContext*, const char* url) { return platform::OpenUrl(url); };
    ImGui_ImplDX11_Init(g_device, g_context);

    ImGuiPlatformIO& pio = ImGui::GetPlatformIO();
    pio.Platform_SetClipboardTextFn = SetClipboardHook;

    ImFont* ui = LoadSystemFont(L"segoeui.ttf");
    if (!ui) ui = io.Fonts->AddFontDefault();
    ImFont* mono = LoadSystemFont(L"consola.ttf");
    if (!mono) mono = ui;
    io.FontDefault = ui;

    {
        App app(hwnd);
        g_app = &app;
        hardening::LockInRam(&app, sizeof(app));   // the password fields live in App
        app.SetFonts(ui, mono);
        app.SetCaptureProtected(!allowCapture);

        bool done = false;
        while (!done) {
            MSG msg;
            while (::PeekMessageW(&msg, nullptr, 0U, 0U, PM_REMOVE)) {
                ::TranslateMessage(&msg);
                ::DispatchMessageW(&msg);
                if (msg.message == WM_QUIT) done = true;
            }
            if (done) break;

            for (const std::string& p : g_dropped) app.OnFileDropped(p);
            g_dropped.clear();
            ClearOurClipboard(hwnd, false);

            if (g_occluded && g_swapChain->Present(0, DXGI_PRESENT_TEST) == DXGI_STATUS_OCCLUDED) {
                ::Sleep(10);
                continue;
            }
            g_occluded = false;

            if (g_resizeW != 0 && g_resizeH != 0) {
                CleanupRenderTarget();
                g_swapChain->ResizeBuffers(0, g_resizeW, g_resizeH, DXGI_FORMAT_UNKNOWN, 0);
                g_resizeW = g_resizeH = 0;
                CreateRenderTarget();
            }

            ImGui_ImplDX11_NewFrame();
            ImGui_ImplWin32_NewFrame();
            ImGui::NewFrame();
            app.Frame();
            ImGui::Render();
            if (app.QuitRequested()) done = true;
            FitWindowToContent(hwnd, app.NeededHeight());
            FitWindowWidth(hwnd, app.NeededWidth());

            const float clear[4] = { 0.94f, 0.94f, 0.93f, 1.0f };
            g_context->OMSetRenderTargets(1, &g_rtv, nullptr);
            g_context->ClearRenderTargetView(g_rtv, clear);
            ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());

            const HRESULT hr = g_swapChain->Present(1, 0);
            g_occluded = (hr == DXGI_STATUS_OCCLUDED);
        }
        g_app = nullptr;
    }
    ClearOurClipboard(hwnd, true);

    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();

    CleanupDeviceD3D();
    ::DestroyWindow(hwnd);
    ::UnregisterClassW(wc.lpszClassName, hInstance);
    ::CoUninitialize();
    return 0;
}
