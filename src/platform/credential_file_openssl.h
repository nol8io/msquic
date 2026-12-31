/*++

    Copyright (c) Microsoft Corporation.
    Licensed under the MIT License.

Abstract:

    Loads a PEM credential file into an SSL_CTX.

--*/

#pragma once

#include "openssl/ssl.h"

#if defined(__cplusplus)
extern "C" {
#endif

//
// As SSL_CTX_use_PrivateKey_file (PEM) and SSL_CTX_use_certificate_chain_file,
// but the bytes read from the file, which may hold a private key, are cleansed
// (not on Windows). 1 on success; otherwise 0, with the reason on OpenSSL's error
// queue.
//
int
CxPlatTlsUsePrivateKeyFile(
    _In_ SSL_CTX* Ctx,
    _In_z_ const char* Path
    );

int
CxPlatTlsUseCertificateChainFile(
    _In_ SSL_CTX* Ctx,
    _In_z_ const char* Path
    );

#if defined(__cplusplus)
}
#endif
