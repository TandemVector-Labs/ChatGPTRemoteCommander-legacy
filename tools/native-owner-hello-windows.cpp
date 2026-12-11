#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <wincrypt.h>
#include <userconsentverifierinterop.h>
#include <winrt/base.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Security.Credentials.UI.h>
#include <atomic>
#include <cwchar>
#include <iostream>
#include <string>
#include <vector>
namespace cred=winrt::Windows::Security::Credentials::UI;
constexpr UINT kCompleted=WM_APP+81;
static bool hex64(const wchar_t* text){
 if(!text||wcslen(text)!=64)return false;
 for(size_t i=0;i<64;i++){
  const auto c=text[i];
  if(!((c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f')))return false;
 }
 return true;
}
static bool decodeSummary(const wchar_t* arg,std::wstring& result){
 if(!arg||wcslen(arg)<4||wcslen(arg)>1400)return false;
 std::string ascii;
 for(const wchar_t* p=arg;*p;p++){
  if(*p>127||!( (*p>=L'A'&&*p<=L'Z') ||(*p>=L'a'&&*p<=L'z')
   ||(*p>=L'0'&&*p<=L'9')||*p==L'+'||*p==L'/'||*p==L'='))return false;
  ascii.push_back(static_cast<char>(*p));
 }

 DWORD size=0;
 if(!CryptStringToBinaryA(ascii.c_str(),static_cast<DWORD>(ascii.size()),
  CRYPT_STRING_BASE64,nullptr,&size,nullptr,nullptr)||size<4||size>1000)return false;
 std::vector<BYTE> bytes(size);
 if(!CryptStringToBinaryA(ascii.c_str(),static_cast<DWORD>(ascii.size()),
  CRYPT_STRING_BASE64,bytes.data(),&size,nullptr,nullptr))return false;
 int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,
  reinterpret_cast<const char*>(bytes.data()),static_cast<int>(size),nullptr,0);
 if(n<4||n>500)return false;
 result.resize(n);
 if(MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,
  reinterpret_cast<const char*>(bytes.data()),static_cast<int>(size),
  result.data(),n)!=n)return false;
 for(const wchar_t c:result)
  if((c<32&&c!=L'\n'&&c!=L'\r'&&c!=L'\t')||c==127)return false;
 return true;
}
static winrt::fire_and_forget verifyOwner(HWND hwnd,winrt::hstring message,std::atomic<int>* result){
 try{
  auto interop=winrt::get_activation_factory<cred::UserConsentVerifier,::IUserConsentVerifierInterop>();
  auto op=winrt::capture<winrt::Windows::Foundation::IAsyncOperation<cred::UserConsentVerificationResult>>(
   interop,&::IUserConsentVerifierInterop::RequestVerificationForWindowAsync,
   hwnd,reinterpret_cast<HSTRING>(winrt::get_abi(message)));
  auto proof=co_await op;
  result->store(proof==cred::UserConsentVerificationResult::Verified?0:4);
 }catch(...){result->store(5);}
 PostMessageW(hwnd,kCompleted,0,0);
}
int wmain(int argc,wchar_t**argv){
 const bool checkOnly=argc==2&&wcscmp(argv[1],L"--check")==0;
 const bool verify=argc==4&&wcscmp(argv[1],L"--verify-owner-binding")==0
  &&hex64(argv[2]);
 if(!checkOnly&&!verify)return 32;
 try{
  winrt::init_apartment(winrt::apartment_type::single_threaded);
  auto state=cred::UserConsentVerifier::CheckAvailabilityAsync().get();
  if(state!=cred::UserConsentVerifierAvailability::Available){
   std::cout<<"RC012_WINDOWS_HELLO_UNAVAILABLE"<<std::endl;return 3;
  }
  if(checkOnly){std::cout<<"RC012_WINDOWS_HELLO_AVAILABLE"<<std::endl;return 0;}
  DWORD session=0;
  if(!ProcessIdToSessionId(GetCurrentProcessId(),&session)||session<1)return 5;
  std::wstring summary;
  if(!decodeSummary(argv[3],summary))return 32;
  HINSTANCE inst=GetModuleHandleW(nullptr);
  WNDCLASSW cls{};
  cls.lpfnWndProc=DefWindowProcW;cls.hInstance=inst;
  cls.lpszClassName=L"RC012NativeHelloOwnerWindow";
  if(!RegisterClassW(&cls))return 5;
  HWND hwnd=CreateWindowExW(WS_EX_APPWINDOW|WS_EX_TOPMOST,
   cls.lpszClassName,L"Remote Commander - Windows Hello owner authorization",
   WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU,
   CW_USEDEFAULT,CW_USEDEFAULT,620,180,
   nullptr,nullptr,inst,nullptr);
  if(!hwnd)return 5;
  const std::wstring label=summary+L"\nFingerprint: "+std::wstring(argv[2],16);
  CreateWindowExW(0,L"STATIC",label.c_str(),WS_CHILD|WS_VISIBLE|SS_LEFT,
   18,16,582,104,hwnd,nullptr,inst,nullptr);
  ShowWindow(hwnd,SW_SHOW);
  UpdateWindow(hwnd);
  SetForegroundWindow(hwnd);
  std::atomic<int> proof{5};
  winrt::hstring message{L"Remote Commander owner authorization: "+label};
  verifyOwner(hwnd,message,&proof);
  MSG msg{};
  while(GetMessageW(&msg,nullptr,0,0)>0){
   if(msg.hwnd==hwnd&&msg.message==kCompleted)break;
   TranslateMessage(&msg);DispatchMessageW(&msg);
  }
  DestroyWindow(hwnd);
  if(proof.load()==0){
   std::cout<<"RC012_WINDOWS_HELLO_OWNER_VERIFIED"<<std::endl;return 0;
  }
  std::cout<<"RC012_WINDOWS_HELLO_OWNER_NOT_VERIFIED"<<std::endl;return proof.load();
 }catch(...){
  std::cout<<"RC012_WINDOWS_HELLO_SYSTEM_DENIED"<<std::endl;return 5;
 }
}