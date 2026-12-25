#include "flutter_window.h"

#include <flutter/standard_method_codec.h>
#include <shobjidl.h>
#include <commdlg.h>
#include <shellapi.h>

#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "flutter/generated_plugin_registrant.h"
#include "utils.h"

// Windows 10 2004's display affinity, for SDKs from before it.
#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x00000011
#endif

namespace {

using flutter::EncodableList;
using flutter::EncodableMap;
using flutter::EncodableValue;

// [left, top, right, bottom], in the app's logical pixels.
Win32Window::Box BoxOf(const EncodableValue& value) {
  Win32Window::Box box;
  const auto* edges = std::get_if<EncodableList>(&value);
  if (!edges || edges->size() != 4) {
    return box;
  }
  double numbers[4] = {0, 0, 0, 0};
  for (size_t i = 0; i < 4; i++) {
    const EncodableValue& edge = (*edges)[i];
    if (const auto* d = std::get_if<double>(&edge)) {
      numbers[i] = *d;
    } else if (std::holds_alternative<int32_t>(edge) ||
               std::holds_alternative<int64_t>(edge)) {
      numbers[i] = static_cast<double>(edge.LongValue());
    }
  }
  box.left = numbers[0];
  box.top = numbers[1];
  box.right = numbers[2];
  box.bottom = numbers[3];
  return box;
}

Win32Window::Box BoxAt(const EncodableMap& map, const char* key) {
  const auto found = map.find(EncodableValue(key));
  return found == map.end() ? Win32Window::Box() : BoxOf(found->second);
}

std::vector<Win32Window::Box> BoxesAt(const EncodableMap& map,
                                      const char* key) {
  std::vector<Win32Window::Box> boxes;
  const auto found = map.find(EncodableValue(key));
  if (found == map.end()) {
    return boxes;
  }
  if (const auto* list = std::get_if<EncodableList>(&found->second)) {
    for (const EncodableValue& value : *list) {
      boxes.push_back(BoxOf(value));
    }
  }
  return boxes;
}

// Where the app draws minimize, maximize, and close, if it does.
struct Buttons {
  Win32Window::Box boxes[3];
  bool has[3] = {false, false, false};
};

Buttons ButtonsAt(const EncodableMap& map) {
  Buttons buttons;
  const auto found = map.find(EncodableValue("buttons"));
  const auto* named =
      found == map.end() ? nullptr : std::get_if<EncodableMap>(&found->second);
  if (!named) {
    return buttons;
  }
  const char* names[3] = {"minimize", "maximize", "close"};
  for (int i = 0; i < 3; i++) {
    const auto box = named->find(EncodableValue(names[i]));
    if (box != named->end()) {
      buttons.boxes[i] = BoxOf(box->second);
      buttons.has[i] = true;
    }
  }
  return buttons;
}

// Whether screenshots, screen recordings, and screen sharing may take the
// window, as the person chose in Settings (app/lib/window_chrome.dart). Kept
// out, it's left out of them on Windows 10 2004 and later, and shows black
// in them before that (WDA_MONITOR), the most those versions can do.
void AllowCapture(HWND window, bool allowed) {
  if (allowed) {
    SetWindowDisplayAffinity(window, WDA_NONE);
  } else if (!SetWindowDisplayAffinity(window, WDA_EXCLUDEFROMCAPTURE)) {
    SetWindowDisplayAffinity(window, WDA_MONITOR);
  }
}

// A string as Windows takes it.
std::wstring Utf16FromUtf8(const std::string& utf8) {
  if (utf8.empty()) {
    return std::wstring();
  }
  const int length =
      ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
                            static_cast<int>(utf8.size()), nullptr, 0);
  if (length <= 0) {
    return std::wstring();
  }
  std::wstring wide(length, L'\0');
  ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
                        static_cast<int>(utf8.size()), wide.data(), length);
  return wide;
}

// The page is opaque BGRA in top-down order. Fit it to the printable
// rectangle, keeping its aspect ratio even at unequal X and Y resolutions.
bool DrawSheet(HDC dc, const std::vector<uint8_t>& pixels, int w, int h) {
  DOCINFOW doc{};
  doc.cbSize = sizeof(doc);
  doc.lpszDocName = L"PassBundle recovery code";
  if (StartDocW(dc, &doc) <= 0) return false;
  BITMAPINFO image{};
  image.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
  image.bmiHeader.biWidth = w;
  image.bmiHeader.biHeight = -h;
  image.bmiHeader.biPlanes = 1;
  image.bmiHeader.biBitCount = 32;
  image.bmiHeader.biCompression = BI_RGB;
  const int x = GetDeviceCaps(dc, HORZRES), y = GetDeviceCaps(dc, VERTRES);
  const double dx = GetDeviceCaps(dc, LOGPIXELSX);
  const double dy = GetDeviceCaps(dc, LOGPIXELSY);
  if (dx <= 0 || dy <= 0 || StartPage(dc) <= 0) {
    AbortDoc(dc);
    return false;
  }
  const double sx = x / (w * dx), sy = y / (h * dy);
  const double scale = sx < sy ? sx : sy;
  const int width = static_cast<int>(w * dx * scale);
  const int height = static_cast<int>(h * dy * scale);
  SetStretchBltMode(dc, HALFTONE);
  SetBrushOrgEx(dc, 0, 0, nullptr);
  const int lines = StretchDIBits(dc, (x - width) / 2, (y - height) / 2,
      width, height, 0, 0, w, h, pixels.data(), &image, DIB_RGB_COLORS, SRCCOPY);
  if (lines <= 0 || EndPage(dc) <= 0) {
    AbortDoc(dc);
    return false;
  }
  return EndDoc(dc) > 0;
}

template <typename T>
const T* SheetValue(const EncodableMap* args, const char* key) {
  if (!args) return nullptr;
  const auto it = args->find(EncodableValue(key));
  return it == args->end() ? nullptr : std::get_if<T>(&it->second);
}

EncodableValue PrintSheet(HWND owner, const EncodableMap* args) {
  const auto* pixels = SheetValue<std::vector<uint8_t>>(args, "pixels");
  const auto* w = SheetValue<int32_t>(args, "width");
  const auto* h = SheetValue<int32_t>(args, "height");
  if (!pixels || !w || !h || *w <= 0 || *w > 4096 || *h <= 0 || *h > 4096 ||
      pixels->size() != 4ULL * *w * *h) return EncodableValue(false);
  PRINTDLGEXW dialog{};
  dialog.lStructSize = sizeof(dialog);
  dialog.hwndOwner = owner;
  dialog.Flags = PD_RETURNDC | PD_NOSELECTION | PD_NOPAGENUMS |
                 PD_NOCURRENTPAGE | PD_USEDEVMODECOPIESANDCOLLATE;
  dialog.nMinPage = dialog.nMaxPage = dialog.nCopies = 1;
  dialog.nStartPage = START_PAGE_GENERAL;
  EncodableValue answer;
  if (FAILED(PrintDlgExW(&dialog))) {
    answer = EncodableValue(false);
  } else if (dialog.dwResultAction == PD_RESULT_PRINT) {
    answer = EncodableValue(dialog.hDC && DrawSheet(dialog.hDC, *pixels, *w, *h));
  }
  if (dialog.hDC) DeleteDC(dialog.hDC);
  if (dialog.hDevMode) GlobalFree(dialog.hDevMode);
  if (dialog.hDevNames) GlobalFree(dialog.hDevNames);
  return answer;
}

// Whether a method call's arguments say `key` is true.
bool FlagAt(const EncodableMap* arguments, const char* key) {
  if (!arguments) {
    return false;
  }
  const auto wanted = arguments->find(EncodableValue(key));
  return wanted != arguments->end() &&
         std::holds_alternative<bool>(wanted->second) &&
         std::get<bool>(wanted->second);
}

// Asks the person for a file to attach to an item, to send in a file Send
// (`sending`), to import (`importing`; app/lib/transfer.dart), a local
// vault's backup to restore (`restoring`; app/lib/local_vault.dart), or a
// picture for a login's icon (`picture`; app/lib/picked_icons.dart), with
// Windows' own picker (app/lib/attaching.dart): its path and name, or null
// when they chose none. The core reads the file where it is, so nothing is
// copied.
void PickFile(HWND owner,
              bool sending,
              bool importing,
              bool restoring,
              bool picture,
              flutter::MethodResult<EncodableValue>& result) {
  IFileOpenDialog* dialog = nullptr;
  if (FAILED(::CoCreateInstance(CLSID_FileOpenDialog, nullptr,
                                CLSCTX_INPROC_SERVER,
                                IID_PPV_ARGS(&dialog)))) {
    result.Error("picker", "PassBundle couldn't open the file picker.");
    return;
  }
  FILEOPENDIALOGOPTIONS options = 0;
  dialog->GetOptions(&options);
  dialog->SetOptions(options | FOS_FORCEFILESYSTEM | FOS_FILEMUSTEXIST |
                     FOS_PATHMUSTEXIST);
  dialog->SetTitle(restoring   ? L"Choose a backup to restore"
                   : importing ? L"Choose a file to import"
                   : sending   ? L"Choose a file to send"
                   : picture   ? L"Choose a picture"
                               : L"Attach a file");
  dialog->SetOkButtonLabel(restoring || importing || sending || picture
                               ? L"Choose"
                               : L"Attach");
  const HRESULT shown = dialog->Show(owner);
  std::string path;
  IShellItem* item = nullptr;
  if (SUCCEEDED(shown) && SUCCEEDED(dialog->GetResult(&item))) {
    PWSTR wide = nullptr;
    if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &wide))) {
      path = Utf8FromUtf16(wide);
      ::CoTaskMemFree(wide);
    }
    item->Release();
  }
  dialog->Release();
  if (shown == HRESULT_FROM_WIN32(ERROR_CANCELLED)) {
    result.Success();
    return;
  }
  if (path.empty()) {
    result.Error("picker", "PassBundle couldn't open that file.");
    return;
  }
  const size_t slash = path.find_last_of("\\/");
  result.Success(EncodableValue(EncodableMap{
      {EncodableValue("path"), EncodableValue(path)},
      {EncodableValue("name"),
       EncodableValue(slash == std::string::npos ? path
                                                 : path.substr(slash + 1))},
  }));
}

// Asks where to save an export (app/lib/transfer.dart), a local vault's
// backup (`backup`), or the sheet to fill in by hand (`sheet`; both
// app/lib/local_vault.dart), suggesting `name`, with Windows' own dialog,
// which asks before replacing a file that's there: its path, or null when
// the person gave up. The core writes the file itself, or the app the sheet.
void SaveFile(HWND owner,
              const std::string& name,
              bool backup,
              bool sheet,
              flutter::MethodResult<EncodableValue>& result) {
  IFileSaveDialog* dialog = nullptr;
  if (FAILED(::CoCreateInstance(CLSID_FileSaveDialog, nullptr,
                                CLSCTX_INPROC_SERVER,
                                IID_PPV_ARGS(&dialog)))) {
    result.Error("picker", "PassBundle couldn't open the save dialog.");
    return;
  }
  FILEOPENDIALOGOPTIONS options = 0;
  dialog->GetOptions(&options);
  dialog->SetOptions(options | FOS_FORCEFILESYSTEM | FOS_OVERWRITEPROMPT |
                     FOS_PATHMUSTEXIST);
  dialog->SetTitle(backup  ? L"Save a backup"
                   : sheet ? L"Save the sheet"
                           : L"Save your export");
  dialog->SetOkButtonLabel(L"Save");
  const std::wstring wide_name = Utf16FromUtf8(name);
  if (!wide_name.empty()) {
    dialog->SetFileName(wide_name.c_str());
  }
  // Its kind, so Windows keeps the extension on a name typed without one.
  const size_t dot = name.find_last_of('.');
  const std::wstring extension =
      dot == std::string::npos ? std::wstring()
                               : Utf16FromUtf8(name.substr(dot + 1));
  if (!extension.empty()) {
    dialog->SetDefaultExtension(extension.c_str());
  }
  const HRESULT shown = dialog->Show(owner);
  std::string path;
  IShellItem* item = nullptr;
  if (SUCCEEDED(shown) && SUCCEEDED(dialog->GetResult(&item))) {
    PWSTR wide = nullptr;
    if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &wide))) {
      path = Utf8FromUtf16(wide);
      ::CoTaskMemFree(wide);
    }
    item->Release();
  }
  dialog->Release();
  if (shown == HRESULT_FROM_WIN32(ERROR_CANCELLED)) {
    result.Success();
    return;
  }
  if (path.empty()) {
    result.Error("picker", "PassBundle couldn't save there.");
    return;
  }
  result.Success(EncodableValue(path));
}

EncodableValue ButtonName(Win32Window::Button button) {
  switch (button) {
    case Win32Window::kMinimize:
      return EncodableValue("minimize");
    case Win32Window::kMaximize:
      return EncodableValue("maximize");
    case Win32Window::kClose:
      return EncodableValue("close");
    default:
      return EncodableValue();
  }
}

}  // namespace

FlutterWindow::FlutterWindow(const flutter::DartProject& project)
    : project_(project) {}

FlutterWindow::~FlutterWindow() {}

bool FlutterWindow::OnCreate() {
  if (!Win32Window::OnCreate()) {
    return false;
  }
  // Out of screenshots, screen recordings, and screen sharing from the
  // start; the app lets it in only if the person allowed that (`capture`).
  AllowCapture(GetHandle(), false);

  RECT frame = GetClientArea();

  // The size here must match the window dimensions to avoid unnecessary surface
  // creation / destruction in the startup path.
  flutter_controller_ = std::make_unique<flutter::FlutterViewController>(
      frame.right - frame.left, frame.bottom - frame.top, project_);
  // Ensure that basic setup of the controller was successful.
  if (!flutter_controller_->engine() || !flutter_controller_->view()) {
    return false;
  }
  RegisterPlugins(flutter_controller_->engine());
  computer_ = std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
      flutter_controller_->engine()->messenger(), "passbundle/computer",
      &flutter::StandardMethodCodec::GetInstance());
  window_ = std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
      flutter_controller_->engine()->messenger(), "passbundle/window",
      &flutter::StandardMethodCodec::GetInstance());
  platform_ = std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
      flutter_controller_->engine()->messenger(), "passbundle/platform",
      &flutter::StandardMethodCodec::GetInstance());
  platform_->SetMethodCallHandler(
      [this](const flutter::MethodCall<flutter::EncodableValue>& call,
             std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>>
                 result) {
        const auto* arguments =
            std::get_if<flutter::EncodableMap>(call.arguments());
        if (call.method_name() == "printSheet") {
          result->Success(PrintSheet(GetHandle(), arguments));
        } else if (call.method_name() == "sheetDate") {
          wchar_t date[128]{};
          if (GetDateFormatEx(LOCALE_NAME_USER_DEFAULT, DATE_SHORTDATE, nullptr,
                              nullptr, date, 128, nullptr)) {
            result->Success(EncodableValue(Utf8FromUtf16(date)));
          } else {
            result->Success();
          }
        } else if (call.method_name() == "openAuthenticator") {
          const auto* url = SheetValue<std::string>(arguments, "url");
          const bool opened = url && url->rfind("otpauth://totp/", 0) == 0 &&
              reinterpret_cast<INT_PTR>(ShellExecuteW(GetHandle(), L"open",
                  Utf16FromUtf8(*url).c_str(), nullptr, nullptr, SW_SHOWNORMAL)) > 32;
          result->Success(EncodableValue(opened));
        } else if (call.method_name() == "pickFile") {
          PickFile(GetHandle(), FlagAt(arguments, "send"),
                   FlagAt(arguments, "import"), FlagAt(arguments, "restore"),
                   FlagAt(arguments, "picture"), *result);
        } else if (call.method_name() == "saveFile") {
          std::string name;
          if (arguments) {
            const auto given =
                arguments->find(flutter::EncodableValue("name"));
            if (given != arguments->end()) {
              if (const auto* text = std::get_if<std::string>(&given->second)) {
                name = *text;
              }
            }
          }
          SaveFile(GetHandle(), name, FlagAt(arguments, "backup"),
                   FlagAt(arguments, "sheet"), *result);
        } else {
          result->NotImplemented();
        }
      });
  window_->SetMethodCallHandler(
      [this](const flutter::MethodCall<flutter::EncodableValue>& call,
             std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>>
                 result) {
        const std::string& method = call.method_name();
        const auto* arguments =
            std::get_if<flutter::EncodableMap>(call.arguments());
        if (method == "frame") {
          result->Success(Frame());
        } else if (method == "minimize" || method == "maximize" ||
                   method == "close") {
          Press(method == "minimize"   ? kMinimize
                : method == "maximize" ? kMaximize
                                       : kClose);
          result->Success();
        } else if (method == "chrome" && arguments) {
          const Buttons buttons = ButtonsAt(*arguments);
          SetChrome(BoxAt(*arguments, "band"), BoxesAt(*arguments, "holes"),
                    buttons.boxes, buttons.has);
          result->Success();
        } else if (method == "look" && arguments) {
          const auto dark = arguments->find(flutter::EncodableValue("dark"));
          const auto ground =
              arguments->find(flutter::EncodableValue("ground"));
          if (dark == arguments->end() || ground == arguments->end() ||
              !std::holds_alternative<bool>(dark->second) ||
              !(std::holds_alternative<int32_t>(ground->second) ||
                std::holds_alternative<int64_t>(ground->second))) {
            result->Error("arguments", "look takes dark and ground");
            return;
          }
          SetLook(std::get<bool>(dark->second),
                  static_cast<unsigned int>(ground->second.LongValue()));
          result->Success();
        } else if (method == "capture" && arguments) {
          const auto allowed =
              arguments->find(flutter::EncodableValue("allowed"));
          if (allowed == arguments->end() ||
              !std::holds_alternative<bool>(allowed->second)) {
            result->Error("arguments", "capture takes allowed");
            return;
          }
          AllowCapture(GetHandle(), std::get<bool>(allowed->second));
          result->Success();
        } else {
          result->NotImplemented();
        }
      });
  SetChildContent(flutter_controller_->view()->GetNativeWindow());

  flutter_controller_->engine()->SetNextFrameCallback([&]() {
    this->Show();
  });

  // Flutter can complete the first frame before the "show window" callback is
  // registered. The following call ensures a frame is pending to ensure the
  // window is shown. It is a no-op if the first frame hasn't completed yet.
  flutter_controller_->ForceRedraw();

  return true;
}

void FlutterWindow::OnDestroy() {
  computer_ = nullptr;
  window_ = nullptr;
  platform_ = nullptr;
  if (flutter_controller_) {
    flutter_controller_ = nullptr;
  }

  Win32Window::OnDestroy();
}

flutter::EncodableValue FlutterWindow::Frame() const {
  return EncodableValue(EncodableMap{
      {EncodableValue("style"), EncodableValue("windows")},
      {EncodableValue("maximized"), EncodableValue(Maximized())},
      {EncodableValue("active"), EncodableValue(Active())},
  });
}

void FlutterWindow::OnFrameChanged() {
  if (window_) {
    window_->InvokeMethod("frame",
                          std::make_unique<EncodableValue>(Frame()));
  }
}

void FlutterWindow::OnButtonsChanged(Button hovered, Button pressed) {
  if (window_) {
    window_->InvokeMethod(
        "buttons", std::make_unique<EncodableValue>(EncodableMap{
                       {EncodableValue("hovered"), ButtonName(hovered)},
                       {EncodableValue("pressed"), ButtonName(pressed)},
                   }));
  }
}

LRESULT
FlutterWindow::MessageHandler(HWND hwnd, UINT const message,
                              WPARAM const wparam,
                              LPARAM const lparam) noexcept {
  // Give Flutter, including plugins, an opportunity to handle window messages.
  if (flutter_controller_) {
    std::optional<LRESULT> result =
        flutter_controller_->HandleTopLevelWindowProc(hwnd, message, wparam,
                                                      lparam);
    if (result) {
      return *result;
    }
  }

  switch (message) {
    case WM_FONTCHANGE:
      flutter_controller_->engine()->ReloadSystemFonts();
      break;
    case WM_POWERBROADCAST:
      if (wparam == PBT_APMSUSPEND && computer_) {
        computer_->InvokeMethod("sleeping", nullptr);
      }
      break;
  }

  return Win32Window::MessageHandler(hwnd, message, wparam, lparam);
}
