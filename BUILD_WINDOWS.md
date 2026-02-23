# Building and testing the whitebox C/C++ client on Windows (MSVC)

No GCC is required. Use **Visual Studio** (Build Tools or full IDE) and the **x64 Native Tools** command prompt.

## 1. Build the Rust library (release, for import library and DLL)

From the repo root (e.g. `c:\Users\tngochun\sources\qualgo\whitebox`):

```powershell
cargo build --release
```

This produces:

- `target\release\e2esdk.dll` – runtime DLL
- `target\release\e2esdk.dll.lib` – import library for the linker (MSVC uses this as `e2esdk.lib` in the next step)

## 2. Open “x64 Native Tools Command Prompt for VS”

From the Start menu, open **“x64 Native Tools Command Prompt for VS 2022”** (or your VS version).  
This sets `cl`, `link`, and paths so the following commands work.

## 3. Build the C test

From the repo root:

```bat
cl /nologo /W4 /I include tests\whitebox_client_test.c /Fe:whitebox_client_test.exe /link target\release\e2esdk.dll.lib
```

If the linker expects the file as `e2esdk.lib`, use:

```bat
cl /nologo /W4 /I include tests\whitebox_client_test.c /Fe:whitebox_client_test.exe /link target\release\e2esdk.lib
```

Copy the DLL next to the exe so it can load at run time:

```bat
copy target\release\e2esdk.dll .
```

## 4. Build the C++ test

```bat
cl /nologo /W4 /EHsc /I include tests\whitebox_client_test.cpp /Fe:whitebox_client_test_cpp.exe /link target\release\e2esdk.dll.lib
copy target\release\e2esdk.dll .
```

## 5. Run the whitebox server (one terminal)

Start the server with the same keyin you will use in the client (default keyin is `whitebox-default-keyin`):

```powershell
cargo run --release --bin whitebox -- --host 127.0.0.1:14443
```

To persist keys to a folder:

```powershell
cargo run --release --bin whitebox -- --host 127.0.0.1:14443 --keys-dir .\keys
```

## 6. Run the C or C++ test (another terminal)

From the same repo root (where `whitebox_client_test.exe` and `e2esdk.dll` are):

```bat
whitebox_client_test.exe 127.0.0.1:14443 whitebox-default-keyin
```

Or with the C++ exe:

```bat
whitebox_client_test_cpp.exe 127.0.0.1:14443 whitebox-default-keyin
```

If the server was built with a custom keyin (e.g. `WHITEBOX_KEYIN=123123 cargo build --release`), pass that value as the third argument:

```bat
whitebox_client_test.exe 127.0.0.1:14443 123123
```

## Troubleshooting

- **“cannot open file e2esdk.dll.lib”**  
  Check the actual name under `target\release\`. Rust cdylib on MSVC usually produces `e2esdk.dll.lib`. Use that exact name in the `/link` step.

- **“The code execution cannot proceed because e2esdk.dll was not found”**  
  Ensure `e2esdk.dll` is in the same directory as the exe or on `PATH`. The `copy target\release\e2esdk.dll .` step puts it next to the exe.

- **“whitebox_client_connect failed”**  
  Start the whitebox server first and use the same host/port and keyin as in the test command.
