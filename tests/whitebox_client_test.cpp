/**
 * Whitebox client C++ test – uses the C API (same as whitebox_client_test.c).
 *
 * Prerequisite: whitebox server running, e.g.:
 *   cargo run --bin whitebox -- --host 127.0.0.1:14443
 *
 * Build on Windows (MSVC, "x64 Native Tools Command Prompt for VS"):
 *   cl /nologo /W4 /EHsc /I include tests\whitebox_client_test.cpp /Fe:whitebox_client_test.exe /link target\release\e2esdk.lib
 *   copy target\release\e2esdk.dll .
 *
 * Build on Linux/macOS:
 *   g++ -o whitebox_client_test tests/whitebox_client_test.cpp -I include -L target/release -le2esdk
 *   LD_LIBRARY_PATH=target/release ./whitebox_client_test 127.0.0.1:14443 whitebox-default-keyin
 */
#ifdef _MSC_VER
#define _CRT_SECURE_NO_WARNINGS
#endif

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include "whitebox_client.h"

static const size_t PT_LEN = 14;

static int test_aes_key(WhiteboxClient* client, const char* key_id) {
    const unsigned char plaintext[PT_LEN] = "hello whitebox";
    size_t ct_len = 0;
    size_t pt2_len = 0;

    if (whitebox_client_encrypt(client, key_id, plaintext, PT_LEN, nullptr, &ct_len) != 0) {
        std::fprintf(stderr, "encrypt (get size) failed\n");
        return -1;
    }
    std::vector<unsigned char> ciphertext(ct_len);
    if (whitebox_client_encrypt(client, key_id, plaintext, PT_LEN, ciphertext.data(), &ct_len) != 0) {
        std::fprintf(stderr, "encrypt failed\n");
        return -1;
    }

    if (whitebox_client_decrypt(client, key_id, ciphertext.data(), ct_len, nullptr, &pt2_len) != 0) {
        std::fprintf(stderr, "decrypt (get size) failed\n");
        return -1;
    }
    std::vector<unsigned char> plaintext2(pt2_len);
    if (whitebox_client_decrypt(client, key_id, ciphertext.data(), ct_len, plaintext2.data(), &pt2_len) != 0) {
        std::fprintf(stderr, "decrypt failed\n");
        return -1;
    }
    if (pt2_len != PT_LEN || std::memcmp(plaintext, plaintext2.data(), PT_LEN) != 0) {
        std::fprintf(stderr, "decrypt mismatch\n");
        return -1;
    }
    std::printf("  aes256 encrypt/decrypt OK\n");
    return 0;
}

static int test_ecdsa_sign_verify(WhiteboxClient* client, const char* key_id) {
    const unsigned char data[PT_LEN] = "hello whitebox";
    size_t sig_len = 0;

    if (whitebox_client_sign(client, key_id, data, PT_LEN, nullptr, &sig_len) != 0) {
        std::fprintf(stderr, "sign (get size) failed\n");
        return -1;
    }
    std::vector<unsigned char> signature(sig_len);
    if (whitebox_client_sign(client, key_id, data, PT_LEN, signature.data(), &sig_len) != 0) {
        std::fprintf(stderr, "sign failed\n");
        return -1;
    }

    int verify_result = whitebox_client_verify(client, key_id, data, PT_LEN, signature.data(), sig_len);
    if (verify_result != 1) {
        std::fprintf(stderr, "verify failed (got %d)\n", verify_result);
        return -1;
    }
    std::printf("  ecdsa_p256 sign/verify OK\n");
    return 0;
}

int main(int argc, char** argv) {
    const char* host = argc >= 2 ? argv[1] : "127.0.0.1:14443";
    const char* keyin = argc >= 3 ? argv[2] : "whitebox-default-keyin";

    WhiteboxClient* client = whitebox_client_connect(host, keyin);
    if (!client) {
        std::fprintf(stderr, "whitebox_client_connect failed (is server running?)\n");
        return 1;
    }
    std::printf("Connected to %s\n", host);

    char* aes_key_id = nullptr;
    if (whitebox_client_create_key(client, "aes256", &aes_key_id) != 0) {
        std::fprintf(stderr, "create_key aes256 failed\n");
        whitebox_client_free(client);
        return 1;
    }
    std::printf("Created aes256 key: %s\n", aes_key_id);

    if (test_aes_key(client, aes_key_id) != 0) {
        whitebox_client_free_string(aes_key_id);
        whitebox_client_free(client);
        return 1;
    }

    char* sig_key_id = nullptr;
    if (whitebox_client_create_key(client, "ecdsa_p256", &sig_key_id) != 0) {
        std::fprintf(stderr, "create_key ecdsa_p256 failed\n");
        whitebox_client_free_string(aes_key_id);
        whitebox_client_free(client);
        return 1;
    }
    std::printf("Created ecdsa_p256 key: %s\n", sig_key_id);

    if (test_ecdsa_sign_verify(client, sig_key_id) != 0) {
        whitebox_client_free_string(aes_key_id);
        whitebox_client_free_string(sig_key_id);
        whitebox_client_free(client);
        return 1;
    }

    if (whitebox_client_delete_key(client, aes_key_id) != 0) {
        std::fprintf(stderr, "delete_key aes failed\n");
        whitebox_client_free_string(aes_key_id);
        whitebox_client_free_string(sig_key_id);
        whitebox_client_free(client);
        return 1;
    }
    whitebox_client_free_string(aes_key_id);
    if (whitebox_client_delete_key(client, sig_key_id) != 0) {
        std::fprintf(stderr, "delete_key ecdsa failed\n");
        whitebox_client_free_string(sig_key_id);
        whitebox_client_free(client);
        return 1;
    }
    whitebox_client_free_string(sig_key_id);

    if (whitebox_client_end_session(client) != 0) {
        std::fprintf(stderr, "end_session failed\n");
        whitebox_client_free(client);
        return 1;
    }
    whitebox_client_free(client);

    std::printf("All whitebox C++ client tests passed.\n");
    return 0;
}
