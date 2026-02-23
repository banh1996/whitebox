# Whitebox (software HSM)

## 1. Introduce

Whitebox has **two roles**:

- **Server** – Hosts the whitebox (HSM-like): holds keys encrypted by a root key. Exposes TCP API: create/delete keys (by ID only; keys cannot be read), encrypt, decrypt, sign, verify. **Session is required before any API use**: client must create session (ECDH), then authenticate with a signature from the key pair derived from **keyin**. Keyin is set at **compile time** (file `keyin.txt` or env `WHITEBOX_KEYIN`).

- **Client** – Connects to the server, creates session, authenticates using the key pair derived from keyin (same keyin as server build), then calls APIs (create key, delete key, encrypt, decrypt, sign, verify, end session).

**Auth key pair**: A deterministic ECDSA P-256 key pair is derived from keyin. Use `whitebox-keygen --keyin <keyin> -o auth` to export `auth.key` and `auth.pub` for inspection or testing.

**Multi-client**: Server accepts multiple concurrent clients; each gets its own session.

Supported platforms: **Windows, Linux, macOS** natively, and **Docker**.

---

## 2. Install prerequisites

- **Rust**: [rustup](https://rustup.rs/) (rustc, cargo).
- **C/C++** (for E2EE C wrapper and whitebox C client): GCC or Clang (Linux/macOS), or MinGW-w64 (Windows).
- **Cross-compile** (optional):
  ```bash
  rustup target add x86_64-pc-windows-msvc
  rustup target add aarch64-apple-ios x86_64-apple-ios
  rustup target add aarch64-linux-android x86_64-linux-android
  cargo install cargo-ndk
  ```

---

## 3. Build

From the repo root (e2esdk/whitebox folder):

### 3.1 Keyin at compile time
Keyin is used to derive the auth key pair. Set it **when compiling** (not via env at runtime):

**Option A – file** (recommended): create `keyin.txt` in project root with your keyin value, then build:
```bash
echo 123123 > keyin.txt
cargo build --release
```

**Option B – env at build**:
```bash
# Linux/macOS:
WHITEBOX_KEYIN=123123 cargo build --release
# Windows PowerShell:
$env:WHITEBOX_KEYIN="123123"; cargo build --release
```

### 3.2 Whitebox server
```bash
cargo build --release --bin whitebox
```

### 3.3 Whitebox keygen (export auth key pair)
```bash
cargo build --release --bin whitebox-keygen
./target/release/whitebox-keygen --keyin 123123 -o auth
# Creates auth.key and auth.pub
```

### 3.4 Whitebox client (Rust)
```bash
cargo build --release --bin whitebox-client
```

### 3.5 C/C++ client library (whitebox)
The library is built as **rlib + cdylib** by default, so you get both Rust and a shared library for C/C++.

```bash
cargo build --release
```

- **Linux**: `target/release/libe2esdk.so`
- **macOS**: `target/release/libe2esdk.dylib`
- **Windows**: `target/release/e2esdk.dll` (and `.dll.lib` for linking)

C/C++ code should include `include/whitebox_client.h` and link against the cdylib (see Test section).

---

## 4. Run

### 4.1 Whitebox server (native)
```bash
# Default bind 127.0.0.1:14443
./target/release/whitebox --host 127.0.0.1:14443

# Custom host:port
./target/release/whitebox --host 0.0.0.0:14443
```

**Windows**: `target\release\whitebox.exe --host 127.0.0.1:14443`

### 4.2 Whitebox client CLI (Rust)
Ensure the server is running and use the **same keyin** the server was built with.

```bash
# Connect and run built-in test
./target/release/whitebox-client --host 127.0.0.1:14443 --keyin 123123 test

# Create key
./target/release/whitebox-client --host 127.0.0.1:14443 --keyin 123123 create-key aes256

# Encrypt (plaintext base64)
./target/release/whitebox-client --host 127.0.0.1:14443 --keyin 123123 encrypt --key-id <KEY_ID> --plaintext <BASE64>

# Decrypt, sign, verify, delete-key: see --help
./target/release/whitebox-client --help
```

### 4.3 Docker
```bash
# Build image (optionally set auth key)
docker compose build --build-arg WHITEBOX_KEYIN=123123

# Run container (port 14443)
docker compose up -d

# Server inside container listens on 0.0.0.0:14443; use host 127.0.0.1 or host.docker.internal from clients.
```

---

## 5. Test

### 5.1 Rust unit tests
```bash
cargo test
```

Runs unit tests: `whitebox::root_key`, `auth`, `key_store`, `session`, `protocol`.

### 5.2 Whitebox integration tests (ignored by default)
```bash
# Single client flow
cargo test --ignored server_client_full_flow

# Multi-client concurrent (3 clients)
cargo test --ignored multi_client_concurrent
```

Uses keyin from build (keyin.txt or WHITEBOX_KEYIN).

### 5.3 Whitebox C client test
Start the whitebox server first (same keyin), then build and run the C test:

```bash
# Terminal 1 – server
WHITEBOX_KEYIN=123123 cargo run --release --bin whitebox -- --host 127.0.0.1:14443

# Terminal 2 – build and run C test
cargo build --release
# Linux:
gcc tests/whitebox_client_test.c -o whitebox_client_test -Ltarget/release -le2esdk -Iinclude
LD_LIBRARY_PATH=./target/release ./whitebox_client_test 127.0.0.1:14443 123123
# macOS:
LD_LIBRARY_PATH=./target/release ./whitebox_client_test 127.0.0.1:14443 123123
# Windows (MinGW): link with -le2esdk, copy e2esdk.dll next to .exe or in PATH
whitebox_client_test.exe 127.0.0.1:14443 123123
```

---

## 6. Deployment

From the repo root:

- **Linux**: `sudo ./deploy/install_sdk_linux.sh`
- **Windows** (admin): `./deploy/install_sdk_windows.bat`
- **Android**: `sudo ./deploy/install_sdk_android.sh /path/to/android-ndk`
- **iOS** (macOS): `sudo ./deploy/install_sdk_ios.sh`

Use the installed E2EE shared library (and, if needed, whitebox client symbols from the same lib) in your app.

---

## 7. Continuous Integration

Build and test on Linux, macOS, and Windows via GitHub Actions (see `.github/workflows/ci.yml`).

---

## 8. Summary

| Item            | Command / note |
|----------------|----------------|
| **Introduce**  | Whitebox server (HSM-like) + client (Rust + C API). Session required; auth via key pair derived from keyin. |
| **Build**      | `cargo build --release`; whitebox server: `WHITEBOX_KEYIN=… cargo build --release --bin whitebox`; client: `--bin whitebox-client`. |
| **Run server**| `./target/release/whitebox --host 127.0.0.1:14443` or Docker: `docker compose up -d`. |
| **Run client**| `./target/release/whitebox-client --host … --keyin … test` (or other subcommands). |
| **Test**       | `cargo test` (unit); `cargo test server_client_full_flow --test whitebox_integration` (integration); C tests: build with gcc and run with server. |
| **Platforms**  | Windows, Linux, macOS natively; Docker for server. |
