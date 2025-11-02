library TestDll;

uses
  System.SysUtils,
  System.Classes,
  Winapi.Windows,
  Winapi.Messages;

{$R *.res}

// Exported function that will be called by the reflective loader
procedure MyExportedFunction; stdcall;
begin
  MessageBox(0, 'Hello from MyExportedFunction!', 'Delphi Reflective DLL', MB_OK or MB_ICONINFORMATION);
end;

// DLL entry point
procedure DllMain(Reason: DWORD);
begin
  case Reason of
    DLL_PROCESS_ATTACH:
      begin
        MessageBox(0, 'DLL attached!', 'Delphi Reflective DLL', MB_OK or MB_ICONINFORMATION);
      end;
    DLL_PROCESS_DETACH:
      begin
        // Cleanup code here if needed
      end;
    DLL_THREAD_ATTACH:
      begin
        // Thread initialization code here if needed
      end;
    DLL_THREAD_DETACH:
      begin
        // Thread cleanup code here if needed
      end;
  end;
end;

exports
  MyExportedFunction;

begin
  DllProc := @DllMain;
  DllMain(DLL_PROCESS_ATTACH);
end.

