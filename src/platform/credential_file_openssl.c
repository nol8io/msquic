/*++

    Copyright (c) Microsoft Corporation.
    Licensed under the MIT License.

Abstract:

    Loads a PEM credential file into an SSL_CTX and cleanses the bytes read from
    it, which OpenSSL's own two functions leave in the freed stream buffer. Not on
    Windows, where the stream may belong to another C runtime.

--*/

#include "platform_internal.h"
#include "credential_file_openssl.h"

#include "openssl/bio.h"
#include "openssl/err.h"
#include "openssl/pem.h"
#include "openssl/x509.h"

#define CXPLAT_CREDENTIAL_FILE_BUFFER_LENGTH 4096

//
// Opens the file with Buffer as its stream's only buffer. NULL when the file
// cannot be opened or buffered so. On Windows the stream keeps its own buffer:
// it is of OpenSSL's C runtime, which may not be this code's.
//
static
BIO*
CxPlatTlsOpenCredentialFile(
    _In_z_ const char* Path,
    _Out_writes_bytes_(BufferLength) char* Buffer,
    _In_ size_t BufferLength
    )
{
    BIO* Bio = BIO_new_file(Path, "rb");
    if (Bio == NULL) {
        return NULL;
    }
#ifdef _WIN32
    UNREFERENCED_PARAMETER(Buffer);
    UNREFERENCED_PARAMETER(BufferLength);
#else
    FILE* File = NULL;
    if (BIO_get_fp(Bio, &File) != 1 ||
        setvbuf(File, Buffer, _IOFBF, BufferLength) != 0) {
        ERR_raise(ERR_LIB_SSL, ERR_R_SYS_LIB);
        BIO_free(Bio);
        return NULL;
    }
#endif
    return Bio;
}

int
CxPlatTlsUsePrivateKeyFile(
    _In_ SSL_CTX* Ctx,
    _In_z_ const char* Path
    )
{
    char Buffer[CXPLAT_CREDENTIAL_FILE_BUFFER_LENGTH];
    EVP_PKEY* Key = NULL;
    int Result = 0;

    BIO* Bio = CxPlatTlsOpenCredentialFile(Path, Buffer, sizeof(Buffer));
    if (Bio == NULL) {
        goto Exit;
    }

    Key =
        PEM_read_bio_PrivateKey(
            Bio,
            NULL,
            SSL_CTX_get_default_passwd_cb(Ctx),
            SSL_CTX_get_default_passwd_cb_userdata(Ctx));
    if (Key != NULL) {
        Result = SSL_CTX_use_PrivateKey(Ctx, Key);
    }

Exit:

    EVP_PKEY_free(Key);
    BIO_free(Bio); // Closes the stream, which may still use Buffer.
    OPENSSL_cleanse(Buffer, sizeof(Buffer));
    return Result;
}

//
// The steps of OpenSSL's use_certificate_chain_file (ssl/ssl_rsa.c).
//
int
CxPlatTlsUseCertificateChainFile(
    _In_ SSL_CTX* Ctx,
    _In_z_ const char* Path
    )
{
    char Buffer[CXPLAT_CREDENTIAL_FILE_BUFFER_LENGTH];
    pem_password_cb* PasswordCallback = SSL_CTX_get_default_passwd_cb(Ctx);
    void* PasswordContext = SSL_CTX_get_default_passwd_cb_userdata(Ctx);
    X509* Leaf = NULL;
    unsigned long Error = 0;
    int Result = 0;

    ERR_clear_error(); // An older error would fail the check after use_certificate.

    BIO* Bio = CxPlatTlsOpenCredentialFile(Path, Buffer, sizeof(Buffer));
    if (Bio == NULL) {
        goto Exit;
    }

    Leaf = PEM_read_bio_X509_AUX(Bio, NULL, PasswordCallback, PasswordContext);
    if (Leaf == NULL) {
        goto Exit;
    }

    //
    // A key that does not match leaves an error even where 1 is returned.
    //
    if (SSL_CTX_use_certificate(Ctx, Leaf) != 1 ||
        ERR_peek_error() != 0 ||
        SSL_CTX_clear_chain_certs(Ctx) != 1) {
        goto Exit;
    }

    for (;;) {
        X509* Issuer = PEM_read_bio_X509(Bio, NULL, PasswordCallback, PasswordContext);
        if (Issuer == NULL) {
            break;
        }
        if (SSL_CTX_add0_chain_cert(Ctx, Issuer) != 1) {
            X509_free(Issuer);
            goto Exit;
        }
    }

    //
    // The loop ends at the end of the file; any other error is a real one.
    //
    Error = ERR_peek_last_error();
    if (ERR_GET_LIB(Error) == ERR_LIB_PEM &&
        ERR_GET_REASON(Error) == PEM_R_NO_START_LINE) {
        ERR_clear_error();
        Result = 1;
    }

Exit:

    X509_free(Leaf);
    BIO_free(Bio); // Closes the stream, which may still use Buffer.
    OPENSSL_cleanse(Buffer, sizeof(Buffer));
    return Result;
}
