/**
 * Whitebox client C API test – exercises all client APIs.
 *
 * Prerequisite: start whitebox server with matching keyin, e.g.:
 *   cargo run --bin whitebox -- --host 127.0.0.1:14443 [--keys-dir ./keys]
 *
 * Run (same keyin as server was built with):
 *   whitebox_client_test.exe 127.0.0.1:14443 whitebox-default-keyin
 *
 * Build on Windows (MSVC, from "x64 Native Tools Command Prompt for VS"):
 *   cl /nologo /W4 /I include tests\whitebox_client_test.c /Fe:whitebox_client_test.exe /link target\release\e2esdk.lib
 *   copy target\release\e2esdk.dll .
 *   whitebox_client_test.exe 127.0.0.1:14443 whitebox-default-keyin
 *
 * Build on Linux/macOS (gcc/clang):
 *   gcc -o whitebox_client_test tests/whitebox_client_test.c -I include -L target/release -le2esdk
 *   LD_LIBRARY_PATH=target/release ./whitebox_client_test 127.0.0.1:14443 whitebox-default-keyin
 */
#ifdef _MSC_VER
#define _CRT_SECURE_NO_WARNINGS
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "whitebox_client.h"

#define PT_LEN 14
#define BUF_SIZE 4096

static int test_aes_key(WhiteboxClient* client, const char* key_id) {
    const unsigned char plaintext[PT_LEN] = "hello whitebox";
    size_t ct_len = 0;
    size_t pt2_len = 0;
    unsigned char* ciphertext = NULL;
    unsigned char* plaintext2 = NULL;

    if (whitebox_client_encrypt(client, key_id, plaintext, PT_LEN, NULL, &ct_len) != 0) {
        fprintf(stderr, "encrypt (get size) failed\n");
        return -1;
    }
    ciphertext = (unsigned char*)malloc(ct_len);
    if (!ciphertext) return -1;
    if (whitebox_client_encrypt(client, key_id, plaintext, PT_LEN, ciphertext, &ct_len) != 0) {
        fprintf(stderr, "encrypt failed\n");
        free(ciphertext);
        return -1;
    }

    if (whitebox_client_decrypt(client, key_id, ciphertext, ct_len, NULL, &pt2_len) != 0) {
        fprintf(stderr, "decrypt (get size) failed\n");
        free(ciphertext);
        return -1;
    }
    plaintext2 = (unsigned char*)malloc(pt2_len);
    if (!plaintext2) {
        free(ciphertext);
        return -1;
    }
    if (whitebox_client_decrypt(client, key_id, ciphertext, ct_len, plaintext2, &pt2_len) != 0) {
        fprintf(stderr, "decrypt failed\n");
        free(ciphertext);
        free(plaintext2);
        return -1;
    }
    if (pt2_len != PT_LEN || memcmp(plaintext, plaintext2, PT_LEN) != 0) {
        fprintf(stderr, "decrypt mismatch\n");
        free(ciphertext);
        free(plaintext2);
        return -1;
    }
    free(ciphertext);
    free(plaintext2);
    printf("  aes256 encrypt/decrypt OK\n");
    return 0;
}

static int test_ecdsa_sign_verify(WhiteboxClient* client, const char* key_id) {
    const unsigned char data[PT_LEN] = "hello whitebox";
    size_t sig_len = 0;
    unsigned char* signature = NULL;
    int verify_result;

    if (whitebox_client_sign(client, key_id, data, PT_LEN, NULL, &sig_len) != 0) {
        fprintf(stderr, "sign (get size) failed\n");
        return -1;
    }
    signature = (unsigned char*)malloc(sig_len);
    if (!signature) return -1;
    if (whitebox_client_sign(client, key_id, data, PT_LEN, signature, &sig_len) != 0) {
        fprintf(stderr, "sign failed\n");
        free(signature);
        return -1;
    }

    verify_result = whitebox_client_verify(client, key_id, data, PT_LEN, signature, sig_len);
    free(signature);
    if (verify_result != 1) {
        fprintf(stderr, "verify failed (got %d)\n", verify_result);
        return -1;
    }
    printf("  ecdsa_p256 sign/verify OK\n");
    return 0;
}

int main(int argc, char** argv) {
    const char* host = argc >= 2 ? argv[1] : "127.0.0.1:14443";
    const char* keyin = argc >= 3 ? argv[2] : "whitebox-default-keyin";

    WhiteboxClient* client = whitebox_client_connect(host, keyin);
    if (!client) {
        fprintf(stderr, "whitebox_client_connect failed (is server running?)\n");
        return 1;
    }
    printf("Connected to %s\n", host);

    /* Create AES key */
    char* aes_key_id = NULL;
    if (whitebox_client_create_key(client, "aes256", &aes_key_id) != 0) {
        fprintf(stderr, "create_key aes256 failed\n");
        whitebox_client_free(client);
        return 1;
    }
    printf("Created aes256 key: %s\n", aes_key_id);

    if (test_aes_key(client, aes_key_id) != 0) {
        whitebox_client_free_string(aes_key_id);
        whitebox_client_free(client);
        return 1;
    }

    /* Create ECDSA key */
    char* sig_key_id = NULL;
    if (whitebox_client_create_key(client, "ecdsa_p256", &sig_key_id) != 0) {
        fprintf(stderr, "create_key ecdsa_p256 failed\n");
        whitebox_client_free_string(aes_key_id);
        whitebox_client_free(client);
        return 1;
    }
    printf("Created ecdsa_p256 key: %s\n", sig_key_id);

    if (test_ecdsa_sign_verify(client, sig_key_id) != 0) {
        whitebox_client_free_string(aes_key_id);
        whitebox_client_free_string(sig_key_id);
        whitebox_client_free(client);
        return 1;
    }

    /* Delete keys */
    if (whitebox_client_delete_key(client, aes_key_id) != 0) {
        fprintf(stderr, "delete_key aes failed\n");
        whitebox_client_free_string(aes_key_id);
        whitebox_client_free_string(sig_key_id);
        whitebox_client_free(client);
        return 1;
    }
    whitebox_client_free_string(aes_key_id);
    if (whitebox_client_delete_key(client, sig_key_id) != 0) {
        fprintf(stderr, "delete_key ecdsa failed\n");
        whitebox_client_free_string(sig_key_id);
        whitebox_client_free(client);
        return 1;
    }
    whitebox_client_free_string(sig_key_id);

    if (whitebox_client_end_session(client) != 0) {
        fprintf(stderr, "end_session failed\n");
        whitebox_client_free(client);
        return 1;
    }
    whitebox_client_free(client);

    printf("All whitebox C client tests passed.\n");
    return 0;
}
