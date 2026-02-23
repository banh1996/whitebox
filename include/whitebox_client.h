#ifndef WHITEBOX_CLIENT_H
#define WHITEBOX_CLIENT_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stddef.h>

/**
 * Opaque whitebox client handle (server-side HSM-like connection).
 */
typedef struct WhiteboxClient WhiteboxClient;

/**
 * Connect to whitebox server and establish authenticated session.
 * \param host e.g. "127.0.0.1:14443"
 * \param keyin same value as WHITEBOX_KEYIN used when building the server
 * \return handle or NULL on failure. Free with whitebox_client_free.
 */
WhiteboxClient* whitebox_client_connect(const char* host, const char* keyin);

/**
 * Free handle. Safe to call with NULL.
 */
void whitebox_client_free(WhiteboxClient* handle);

/**
 * Free string returned by whitebox_client_create_key (key_id_out).
 */
void whitebox_client_free_string(char* s);

/**
 * Create a key in the whitebox. Keys cannot be read back.
 * \param key_type "aes256" or "ecdsa_p256"
 * \param key_id_out on success, set to allocated key_id string; caller must free with whitebox_client_free_string
 * \return 0 on success, -1 on error
 */
int whitebox_client_create_key(WhiteboxClient* handle, const char* key_type, char** key_id_out);

/**
 * Delete key by id.
 * \return 0 on success, -1 on error
 */
int whitebox_client_delete_key(WhiteboxClient* handle, const char* key_id);

/**
 * Encrypt plaintext with key.
 * Call with ciphertext=NULL and ciphertext_len pointing to size 0 to get required length; then allocate and call again.
 * \param ciphertext_len in: buffer size, out: actual ciphertext length
 * \return 0 on success, -1 on error
 */
int whitebox_client_encrypt(WhiteboxClient* handle, const char* key_id,
    const unsigned char* plaintext, size_t plaintext_len,
    unsigned char* ciphertext, size_t* ciphertext_len);

/**
 * Decrypt ciphertext with key.
 * Call with plaintext=NULL and plaintext_len pointing to size 0 to get required length; then allocate and call again.
 * \param plaintext_len in: buffer size, out: actual plaintext length
 * \return 0 on success, -1 on error
 */
int whitebox_client_decrypt(WhiteboxClient* handle, const char* key_id,
    const unsigned char* ciphertext, size_t ciphertext_len,
    unsigned char* plaintext, size_t* plaintext_len);

/**
 * Sign data with ECDSA key.
 * Call with signature=NULL and signature_len pointing to size 0 to get required length; then allocate and call again.
 * \param signature_len in: buffer size, out: actual signature length
 * \return 0 on success, -1 on error
 */
int whitebox_client_sign(WhiteboxClient* handle, const char* key_id,
    const unsigned char* data, size_t data_len,
    unsigned char* signature, size_t* signature_len);

/**
 * Verify ECDSA signature.
 * \return 1 if valid, 0 if invalid, -1 on error
 */
int whitebox_client_verify(WhiteboxClient* handle, const char* key_id,
    const unsigned char* data, size_t data_len,
    const unsigned char* signature, size_t signature_len);

/**
 * End session and close connection.
 * \return 0 on success, -1 on error
 */
int whitebox_client_end_session(WhiteboxClient* handle);

#ifdef __cplusplus
}
#endif

#endif /* WHITEBOX_CLIENT_H */
