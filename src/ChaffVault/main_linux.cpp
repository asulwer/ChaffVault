// ChaffVault - SDL2 + OpenGL 3 + Dear ImGui host for Linux (main.cpp is the Windows host).
#include "App.h"
#include "BuildInfo.h"
#include "Hardening.h"
#include "Platform.h"

#include "imgui.h"
#include "imgui_impl_opengl3.h"
#include "imgui_impl_sdl2.h"

#include <SDL.h>
#include <SDL_opengl.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/stat.h>

namespace {

SDL_Window* g_window = nullptr;

// Clipboard hygiene: what this app copies is wiped after 30 s unless the user copied something else
// in the meantime (and when the app exits).
constexpr Uint32 kClipboardClearMs = 30000;
std::string g_clipText;
Uint32 g_clipTime = 0;

void SetClipboardHook(ImGuiContext*, const char* text)
{
    platform::SecureWipe(g_clipText.data(), g_clipText.size());
    g_clipText = text ? text : "";
    if (SDL_SetClipboardText(g_clipText.c_str()) == 0) g_clipTime = SDL_GetTicks();
    if (g_clipTime == 0) g_clipTime = 1;
}

void ClearOurClipboard(bool force)
{
    if (!g_clipTime) return;
    if (!force && SDL_GetTicks() - g_clipTime < kClipboardClearMs) return;
    if (char* cur = SDL_GetClipboardText()) {
        if (g_clipText == cur) SDL_SetClipboardText("");
        platform::SecureWipe(cur, std::strlen(cur));
        SDL_free(cur);
    }
    platform::SecureWipe(g_clipText.data(), g_clipText.size());
    g_clipText.clear();
    g_clipTime = 0;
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
    platform::SecureWipe(base, *reinterpret_cast<size_t*>(base) + 16);
    std::free(base);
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
    style.ScrollbarSize = 0.0f;   // never a scrollbar: the window fits the page (FitWindowToContent)
}

// The desktop's default fonts, as fontconfig resolves them ("sans-serif", "monospace").
std::string FontFile(const char* pattern)
{
    std::string cmd = std::string("fc-match -f '%{file}' '") + pattern + "' 2>/dev/null";
    std::string path;
    if (FILE* f = ::popen(cmd.c_str(), "r")) {
        char buf[1024];
        while (std::fgets(buf, sizeof(buf), f)) path += buf;
        ::pclose(f);
    }
    struct stat st;
    if (!path.empty() && ::stat(path.c_str(), &st) == 0) return path;
    for (const char* p : { "/usr/share/fonts/truetype/ubuntu/Ubuntu-R.ttf", "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
                           "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf" })
        if (::stat(p, &st) == 0) return p;
    return {};
}

ImFont* LoadFont(const char* pattern)
{
    const std::string path = FontFile(pattern);
    // TrueType/OpenType only (stb_truetype); fontconfig may also return Type 1 or bitmap fonts.
    if (path.size() < 4) return nullptr;
    const std::string ext = path.substr(path.size() - 4);
    if (!platform::EndsWithNoCase(ext, ".ttf") && !platform::EndsWithNoCase(ext, ".otf")) return nullptr;
    return ImGui::GetIO().Fonts->AddFontFromFileTTF(path.c_str());
}

// Display scale: CHAFFVAULT_SCALE if set, else the display DPI (96 = 100%), in steps of 25%.
float DisplayScale()
{
    if (const char* env = std::getenv("CHAFFVAULT_SCALE")) {
        const float v = (float)std::atof(env);
        if (v >= 0.5f && v <= 4.0f) return v;
    }
    float dpi = 0.0f;
    if (SDL_GetDisplayDPI(0, &dpi, nullptr, nullptr) != 0 || dpi <= 0.0f) return 1.0f;
    const float s = std::round(dpi / 96.0f * 4.0f) / 4.0f;
    return std::clamp(s, 1.0f, 3.0f);
}

// Sizes the window to the page (see FitWindowToContent in main.cpp): it follows the page when the
// height the page needs changes, never below the starting size or above the usable screen height, and
// the user cannot make it smaller than the page.
void FitWindowToContent(float neededHeight, int minWidth)
{
    static int baseH = 0;
    static int lastNeed = -1;
    if (neededHeight <= 0.0f) return;
    const Uint32 flags = SDL_GetWindowFlags(g_window);
    if (flags & SDL_WINDOW_MINIMIZED) return;
    int w = 0, h = 0;
    SDL_GetWindowSize(g_window, &w, &h);
    if (baseH == 0) baseH = h;

    int maxH = 1 << 20;
    SDL_Rect usable;
    if (SDL_GetDisplayUsableBounds(SDL_GetWindowDisplayIndex(g_window), &usable) == 0) {
        int top = 0, left = 0, bottom = 0, right = 0;
        SDL_GetWindowBordersSize(g_window, &top, &left, &bottom, &right);
        maxH = std::max(200, usable.h - top - bottom);
    }
    const int need = (int)std::ceil(neededHeight);
    SDL_SetWindowMinimumSize(g_window, minWidth, std::min(need, maxH));
    if (flags & SDL_WINDOW_MAXIMIZED) { lastNeed = need; return; }

    int target = h;
    if (need != lastNeed) target = std::max(need, baseH);
    else if (h < need) target = need;
    lastNeed = need;
    target = std::min(target, maxH);
    // Wider when the page needs it (a long passphrase), within the usable width; never narrower.
    int targetW = std::max(w, minWidth);
    if (SDL_GetDisplayUsableBounds(SDL_GetWindowDisplayIndex(g_window), &usable) == 0)
        targetW = std::min(targetW, std::max(w, usable.w));
    if (target != h || targetW != w) SDL_SetWindowSize(g_window, targetW, target);
}

void PumpWhileDialogOpen()
{
    // Answer the window manager (so the window is not reported as frozen) and drop the input that
    // arrives meanwhile: it was meant for the dialog.
    SDL_PumpEvents();
    SDL_FlushEvents(SDL_KEYDOWN, SDL_MOUSEWHEEL);
}

} // namespace

int main(int argc, char** argv)
{
    hardening::HardenProcess();

    // Window class / app id matching chaffvault.desktop, so the desktop shows the right icon and name.
    ::setenv("SDL_VIDEO_X11_WMCLASS", "chaffvault", 0);
    ::setenv("SDL_VIDEO_WAYLAND_WMCLASS", "chaffvault", 0);
    SDL_SetHint(SDL_HINT_VIDEO_X11_NET_WM_BYPASS_COMPOSITOR, "0");
    SDL_SetHint(SDL_HINT_IME_SHOW_UI, "1");

    if (SDL_Init(SDL_INIT_VIDEO | SDL_INIT_TIMER) != 0) {
        std::fprintf(stderr, "ChaffVault: cannot start SDL: %s\n", SDL_GetError());
        return 1;
    }

    SDL_GL_SetAttribute(SDL_GL_CONTEXT_FLAGS, 0);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_PROFILE_MASK, SDL_GL_CONTEXT_PROFILE_CORE);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MAJOR_VERSION, 3);
    SDL_GL_SetAttribute(SDL_GL_CONTEXT_MINOR_VERSION, 0);
    SDL_GL_SetAttribute(SDL_GL_DOUBLEBUFFER, 1);
    SDL_GL_SetAttribute(SDL_GL_DEPTH_SIZE, 0);
    SDL_GL_SetAttribute(SDL_GL_STENCIL_SIZE, 0);

    const float scale = DisplayScale();
    const int minW = (int)(720 * scale), minH = (int)(560 * scale);
    g_window = SDL_CreateWindow("ChaffVault " CHAFFVAULT_VERSION, SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED,
                                (int)(900 * scale), (int)(720 * scale),
                                SDL_WINDOW_OPENGL | SDL_WINDOW_RESIZABLE | SDL_WINDOW_ALLOW_HIGHDPI | SDL_WINDOW_HIDDEN);
    if (!g_window) {
        std::fprintf(stderr, "ChaffVault: cannot create the window: %s\n", SDL_GetError());
        SDL_Quit();
        return 1;
    }
    SDL_SetWindowMinimumSize(g_window, minW, minH);
    SDL_GLContext gl = SDL_GL_CreateContext(g_window);
    if (!gl) {
        std::fprintf(stderr, "ChaffVault: OpenGL 3.0 is not available: %s\n", SDL_GetError());
        SDL_DestroyWindow(g_window);
        SDL_Quit();
        return 1;
    }
    SDL_GL_MakeCurrent(g_window, gl);
    SDL_GL_SetSwapInterval(1);
    SDL_EventState(SDL_DROPFILE, SDL_ENABLE);
    platform::SetDialogPump(PumpWhileDialogOpen);

    IMGUI_CHECKVERSION();
    ImGui::SetAllocatorFunctions(WipingAlloc, WipingFree);
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr;   // nothing written to disk
    io.LogFilename = nullptr;
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;

    ApplyStyle(scale);
    ImGui_ImplSDL2_InitForOpenGL(g_window, gl);
    ImGui_ImplOpenGL3_Init("#version 130");
    ImGui::GetPlatformIO().Platform_SetClipboardTextFn = SetClipboardHook;
    ImGui::GetPlatformIO().Platform_OpenInShellFn = [](ImGuiContext*, const char* url) { return platform::OpenUrl(url); };

    ImFont* ui = LoadFont("sans-serif");
    if (!ui) ui = io.Fonts->AddFontDefault();
    ImFont* mono = LoadFont("monospace");
    if (!mono) mono = ui;
    io.FontDefault = ui;

    SDL_ShowWindow(g_window);
    {
        App app(g_window);
        hardening::LockInRam(&app, sizeof(app));   // the password fields live in App
        app.SetFonts(ui, mono);
        // A file given on the command line ("Open with ChaffVault") opens like a dropped file.
        // Options (--allow-capture: Linux has no capture protection) are ignored.
        for (int i = 1; i < argc; ++i)
            if (argv[i][0] != '-') app.OnFileDropped(argv[i]);

        bool done = false;
        while (!done) {
            SDL_Event e;
            while (SDL_PollEvent(&e)) {
                ImGui_ImplSDL2_ProcessEvent(&e);
                if (e.type == SDL_QUIT) done = true;
                if (e.type == SDL_WINDOWEVENT && e.window.event == SDL_WINDOWEVENT_CLOSE &&
                    e.window.windowID == SDL_GetWindowID(g_window))
                    done = true;
                if (e.type == SDL_DROPFILE && e.drop.file) {
                    app.OnFileDropped(e.drop.file);
                    SDL_free(e.drop.file);
                }
            }
            ClearOurClipboard(false);
            if (SDL_GetWindowFlags(g_window) & SDL_WINDOW_MINIMIZED) {
                SDL_Delay(10);
                continue;
            }

            ImGui_ImplOpenGL3_NewFrame();
            ImGui_ImplSDL2_NewFrame();
            ImGui::NewFrame();
            app.Frame();
            ImGui::Render();
            FitWindowToContent(app.NeededHeight(), std::max(minW, (int)std::ceil(app.NeededWidth())));

            glViewport(0, 0, (int)(io.DisplaySize.x * io.DisplayFramebufferScale.x),
                       (int)(io.DisplaySize.y * io.DisplayFramebufferScale.y));
            glClearColor(0.94f, 0.94f, 0.93f, 1.0f);
            glClear(GL_COLOR_BUFFER_BIT);
            ImGui_ImplOpenGL3_RenderDrawData(ImGui::GetDrawData());
            SDL_GL_SwapWindow(g_window);
        }
    }
    ClearOurClipboard(true);

    ImGui_ImplOpenGL3_Shutdown();
    ImGui_ImplSDL2_Shutdown();
    ImGui::DestroyContext();
    SDL_GL_DeleteContext(gl);
    SDL_DestroyWindow(g_window);
    SDL_Quit();
    return 0;
}
