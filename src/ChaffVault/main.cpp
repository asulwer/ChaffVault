// ChaffVault - Win32 + Direct3D 11 + Dear ImGui host.
#include "App.h"
#include "BuildInfo.h"
#include "Platform.h"

#include "imgui.h"
#include "imgui_impl_win32.h"
#include "imgui_impl_dx11.h"

#include <d3d11.h>
#include <objbase.h>
#include <shellapi.h>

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

// Clipboard hygiene: whatever this app copies is wiped after 30 s, unless the user copied
// something else in the meantime.
constexpr ULONGLONG kClipboardClearMs = 30000;
void (*g_prevSetClipboard)(ImGuiContext*, const char*) = nullptr;
DWORD     g_clipSequence = 0;
ULONGLONG g_clipTime = 0;

void SetClipboardHook(ImGuiContext* ctx, const char* text)
{
    if (g_prevSetClipboard) g_prevSetClipboard(ctx, text);
    g_clipSequence = ::GetClipboardSequenceNumber();
    g_clipTime = ::GetTickCount64();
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
}

} // namespace

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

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
    case WM_DESTROY:
        ::PostQuitMessage(0);
        return 0;
    }
    return ::DefWindowProcW(hWnd, msg, wParam, lParam);
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int)
{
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

    ::DragAcceptFiles(hwnd, TRUE);
    ::ShowWindow(hwnd, SW_SHOWDEFAULT);
    ::UpdateWindow(hwnd);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr;   // portable: no .ini files
    io.LogFilename = nullptr;
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;

    ApplyStyle(scale);
    ImGui_ImplWin32_Init(hwnd);
    ImGui_ImplDX11_Init(g_device, g_context);

    ImGuiPlatformIO& pio = ImGui::GetPlatformIO();
    g_prevSetClipboard = pio.Platform_SetClipboardTextFn;
    pio.Platform_SetClipboardTextFn = SetClipboardHook;

    ImFont* ui = LoadSystemFont(L"segoeui.ttf");
    if (!ui) ui = io.Fonts->AddFontDefault();
    ImFont* mono = LoadSystemFont(L"consola.ttf");
    if (!mono) mono = ui;
    io.FontDefault = ui;

    {
        App app(hwnd);
        app.SetFonts(ui, mono);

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

            const float clear[4] = { 0.94f, 0.94f, 0.93f, 1.0f };
            g_context->OMSetRenderTargets(1, &g_rtv, nullptr);
            g_context->ClearRenderTargetView(g_rtv, clear);
            ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());

            const HRESULT hr = g_swapChain->Present(1, 0);
            g_occluded = (hr == DXGI_STATUS_OCCLUDED);
        }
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
