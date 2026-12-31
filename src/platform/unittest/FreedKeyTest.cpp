/*++

    Copyright (c) Microsoft Corporation.
    Licensed under the MIT License.

Abstract:

    No block freed while a credential is loaded holds any of the private key.
    A program of its own, because it replaces free().

--*/

#include "main.h"
#include "msquic.h"
#include "quic_tls.h"
#include "credential_file_openssl.h"

#include <atomic>
#include <fcntl.h>
#include <malloc.h>
#include <string>
#include <string.h>
#include <sys/stat.h>
#include <thread>
#include <unistd.h>
#include <vector>

#include "openssl/err.h"
#include "openssl/pem.h"
#include "openssl/pkcs12.h"
#include "openssl/x509.h"

//
// The watch.
//

static std::atomic<bool> g_Watching{false};
static std::atomic<int> g_FreedWithKey{0};
//
// Pieces of the private keys in use, as PKCS#8 DER or as one line of PEM text.
// Changed only while the watch is off.
//
static std::vector<std::string> g_Secrets;

//
// Whether the block holds 16 bytes of a secret from a multiple of 16 on: one
// written over in part still tells.
//
static bool
HoldsPieceOfASecret(
    const void* Block,
    size_t Size
    )
{
    for (const auto& Secret : g_Secrets) {
        for (size_t At = 0; At + 16 <= Secret.size(); At += 16) {
            if (memmem(Block, Size, Secret.data() + At, 16) != nullptr) {
                return true;
            }
        }
    }
    return false;
}

extern "C" void __libc_free(void* Block);

//
// An allocator a host sets for OpenSSL itself, in the run of the program that asks
// for it.
//
static const char* const HostAllocator = "MSQUIC_FREEDKEY_HOST_ALLOCATOR";
static void* HostMalloc(size_t Length, const char*, int) { return malloc(Length); }
static void* HostRealloc(void* Block, size_t Length, const char*, int) { return realloc(Block, Length); }
static void HostFree(void* Block, const char*, int) { free(Block); }

//
// Counts the watched frees of a block with some of a key in it; a block that
// realloc() moves is not seen. Zeroes every block, so that nothing the test
// freed itself is found again in a block made of it.
//
extern "C"
void
free(
    void* Block
    ) noexcept
{
    if (Block == nullptr) {
        return;
    }
    const size_t Size = malloc_usable_size(Block);
    if (g_Watching.load() && HoldsPieceOfASecret(Block, Size)) {
        g_FreedWithKey.fetch_add(1);
    }
    explicit_bzero(Block, Size);
    __libc_free(Block);
}

template<class Action>
static int
FreedWithKey(
    const Action& Run
    )
{
    g_FreedWithKey.store(0);
    g_Watching.store(true);
    Run();
    g_Watching.store(false);
    return g_FreedWithKey.load();
}

//
// Keys, certificates and files.
//

static std::string
Contents(
    BIO* Bio
    )
{
    char* Data = nullptr;
    const long Length = BIO_get_mem_data(Bio, &Data);
    std::string Result(Data, (size_t)Length);
    BIO_free(Bio);
    return Result;
}

struct Identity {
    EVP_PKEY* Key;
    X509* Cert;
    std::string KeyPem;
    std::string CertPem;

    explicit Identity(const char* Type) {
        Key =
            strcmp(Type, "RSA") == 0 ?
                EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", (size_t)2048) :
                EVP_PKEY_Q_keygen(nullptr, nullptr, Type);
        Cert = X509_new();
        X509_set_version(Cert, 2);
        ASN1_INTEGER_set(X509_get_serialNumber(Cert), 1);
        X509_gmtime_adj(X509_getm_notBefore(Cert), -60);
        X509_gmtime_adj(X509_getm_notAfter(Cert), 24 * 60 * 60);
        X509_set_pubkey(Cert, Key);
        X509_NAME_add_entry_by_txt(
            X509_get_subject_name(Cert), "CN", MBSTRING_ASC,
            (const unsigned char*)"localhost", -1, -1, 0);
        X509_set_issuer_name(Cert, X509_get_subject_name(Cert));
        X509_sign(Cert, Key, strcmp(Type, "RSA") == 0 ? EVP_sha256() : nullptr);

        BIO* Bio = BIO_new(BIO_s_mem());
        PEM_write_bio_PrivateKey(Bio, Key, nullptr, nullptr, 0, nullptr, nullptr);
        KeyPem = Contents(Bio);
        Bio = BIO_new(BIO_s_mem());
        PEM_write_bio_X509(Bio, Cert);
        CertPem = Contents(Bio);
    }
    ~Identity() {
        X509_free(Cert);
        EVP_PKEY_free(Key);
    }
    Identity(const Identity&) = delete;
    Identity& operator=(const Identity&) = delete;

    std::string EncryptedKeyPem(const char* Password) const {
        BIO* Bio = BIO_new(BIO_s_mem());
        PEM_write_bio_PrivateKey(
            Bio, Key, EVP_aes_256_cbc(), (const unsigned char*)Password,
            (int)strlen(Password), nullptr, nullptr);
        return Contents(Bio);
    }

    std::string Pkcs12(const char* Password) const {
        //
        // -1: neither encrypted nor MACed.
        //
        PKCS12* Blob =
            Password == nullptr ?
                PKCS12_create(nullptr, "test", Key, Cert, nullptr, -1, -1, 0, -1, 0) :
                PKCS12_create(Password, "test", Key, Cert, nullptr, 0, 0, 0, 0, 0);
        BIO* Bio = BIO_new(BIO_s_mem());
        i2d_PKCS12_bio(Bio, Blob);
        PKCS12_free(Blob);
        return Contents(Bio);
    }

    //
    // Makes this key's pieces what the watch looks for: the second half of the
    // DER and of the PEM text, where the private part is.
    //
    void Watch() const {
        g_Secrets.clear();
        PKCS8_PRIV_KEY_INFO* Info = EVP_PKEY2PKCS8(Key);
        unsigned char* Der = nullptr;
        const int DerLength = i2d_PKCS8_PRIV_KEY_INFO(Info, &Der);
        g_Secrets.emplace_back((const char*)Der + DerLength / 2, DerLength - DerLength / 2);
        OPENSSL_free(Der);
        PKCS8_PRIV_KEY_INFO_free(Info);

        std::vector<std::string> Lines;
        size_t Start = KeyPem.find('\n') + 1;
        const size_t End = KeyPem.find("-----END");
        while (Start < End) {
            const size_t Next = KeyPem.find('\n', Start);
            Lines.push_back(KeyPem.substr(Start, Next - Start));
            Start = Next + 1;
        }
        for (size_t i = Lines.size() / 2; i < Lines.size(); ++i) {
            g_Secrets.push_back(Lines[i]);
        }
    }
};

struct Folder {
    std::string Path;
    std::vector<std::string> Made;

    Folder() {
        char Template[] = "/tmp/msquicfreedkeytestXXXXXX";
        Path = mkdtemp(Template);
    }
    ~Folder() {
        for (const auto& File : Made) {
            unlink(File.c_str());
        }
        rmdir(Path.c_str());
    }

    std::string File(const char* Name, const std::string& Content) {
        const std::string FilePath = Path + "/" + Name;
        FILE* Handle = fopen(FilePath.c_str(), "wb");
        fwrite(Content.data(), 1, Content.size(), Handle);
        fclose(Handle);
        Made.push_back(FilePath);
        return FilePath;
    }
};

//
// Loads.
//

static const CXPLAT_TLS_CALLBACKS Callbacks = { nullptr, nullptr, nullptr };

struct LoadResult {
    QUIC_STATUS Status {QUIC_STATUS_INTERNAL_ERROR};
    CXPLAT_SEC_CONFIG* SecConfig {nullptr};
};

_Function_class_(CXPLAT_SEC_CONFIG_CREATE_COMPLETE)
static void
QUIC_API
OnSecConfig(
    _In_ const QUIC_CREDENTIAL_CONFIG* /* CredConfig */,
    _In_opt_ void* Context,
    _In_ QUIC_STATUS Status,
    _In_opt_ CXPLAT_SEC_CONFIG* SecurityConfig
    )
{
    auto Result = (LoadResult*)Context;
    Result->Status = Status;
    Result->SecConfig = SecurityConfig;
}

//
// Creates and deletes a security configuration under the watch.
//
static void
ExpectNoBlockWithKey(
    QUIC_CREDENTIAL_CONFIG Config
    )
{
    for (const uint32_t Client : {0u, (uint32_t)QUIC_CREDENTIAL_FLAG_CLIENT}) {
        SCOPED_TRACE(Client ? "client" : "server");
        Config.Flags = (QUIC_CREDENTIAL_FLAGS)Client;
        LoadResult Result;
        const int Count =
            FreedWithKey([&] {
                CxPlatTlsSecConfigCreate(
                    &Config, CXPLAT_TLS_CREDENTIAL_FLAG_NONE, &Callbacks, &Result, OnSecConfig);
                if (Result.SecConfig != nullptr) {
                    CxPlatTlsSecConfigDelete(Result.SecConfig);
                }
            });
        EXPECT_TRUE(QUIC_SUCCEEDED(Result.Status)) << "status " << Result.Status;
        EXPECT_EQ(Count, 0);
    }
}

static void
ExpectNoBlockWithKeyFromFiles(
    const std::string& CertificateFile,
    const std::string& KeyFile
    )
{
    QUIC_CERTIFICATE_FILE File = { KeyFile.c_str(), CertificateFile.c_str() };
    QUIC_CREDENTIAL_CONFIG Config = {};
    Config.Type = QUIC_CREDENTIAL_TYPE_CERTIFICATE_FILE;
    Config.CertificateFile = &File;
    ExpectNoBlockWithKey(Config);
}

static const char* const KeyTypes[] = { "RSA", "ED25519" };

static void
RunKeyFile()
{
    for (const char* Type : KeyTypes) {
        SCOPED_TRACE(Type);
        Folder Files;
        const Identity Id(Type);
        const auto CertificateFile = Files.File("cert.pem", Id.CertPem);
        const auto KeyFile = Files.File("key.pem", Id.KeyPem);
        Id.Watch();
        ExpectNoBlockWithKeyFromFiles(CertificateFile, KeyFile);
    }
}

TEST(FreedKey, KeyFile)
{
    RunKeyFile();
}

TEST(FreedKey, OneFileForBoth)
{
    for (const char* Type : KeyTypes) {
        SCOPED_TRACE(Type);
        Folder Files;
        const Identity Id(Type);
        //
        // Longer than the stream's buffer, with eight certificates at least.
        //
        std::string Long = Id.CertPem + Id.KeyPem;
        while (Long.size() <= 4096 || Long.size() <= 8 * Id.CertPem.size()) {
            Long += Id.CertPem;
        }
        const std::string Layouts[] = { Id.KeyPem + Id.CertPem, Id.CertPem + Id.KeyPem, Long };
        Id.Watch();
        for (size_t i = 0; i < ARRAYSIZE(Layouts); ++i) {
            SCOPED_TRACE(i);
            const auto Both = Files.File("both.pem", Layouts[i]);
            ExpectNoBlockWithKeyFromFiles(Both, Both);
        }
    }
}

TEST(FreedKey, ProtectedKeyFile)
{
    Folder Files;
    const Identity Id("RSA");
    const char* Password = "PLACEHOLDER";   // approved for cred scan
    const auto CertificateFile = Files.File("cert.pem", Id.CertPem);
    const auto KeyFile = Files.File("key.pem", Id.EncryptedKeyPem(Password));
    Id.Watch();
    QUIC_CERTIFICATE_FILE_PROTECTED File = { KeyFile.c_str(), CertificateFile.c_str(), Password };
    QUIC_CREDENTIAL_CONFIG Config = {};
    Config.Type = QUIC_CREDENTIAL_TYPE_CERTIFICATE_FILE_PROTECTED;
    Config.CertificateFileProtected = &File;
    ExpectNoBlockWithKey(Config);
}

TEST(FreedKey, Pkcs12)
{
    const Identity Id("RSA");
    for (const char* Password : { (const char*)nullptr, "PLACEHOLDER" }) {   // approved for cred scan
        SCOPED_TRACE(Password == nullptr ? "no password" : "password");
        std::string Blob = Id.Pkcs12(Password);
        Id.Watch();
        QUIC_CERTIFICATE_PKCS12 Pkcs12 = { (const uint8_t*)Blob.data(), (uint32_t)Blob.size(), Password };
        QUIC_CREDENTIAL_CONFIG Config = {};
        Config.Type = QUIC_CREDENTIAL_TYPE_CERTIFICATE_PKCS12;
        Config.CertificatePkcs12 = &Pkcs12;
        ExpectNoBlockWithKey(Config);
    }
}

TEST(FreedKey, SecondInitialization)
{
    CxPlatUninitialize();
    ASSERT_TRUE(QUIC_SUCCEEDED(CxPlatInitialize()));
    RunKeyFile();
}

//
// A host that shares this copy of OpenSSL and set its own allocator keeps it: the
// death test runs the program again, which sets one before MsQuic opens.
//
TEST(FreedKey, AHostsAllocatorStays)
{
    ::testing::FLAGS_gtest_death_test_style = "threadsafe";
    setenv(HostAllocator, "1", 1);
    EXPECT_EXIT(
        {
            CRYPTO_malloc_fn Malloc = nullptr;
            CRYPTO_get_mem_functions(&Malloc, nullptr, nullptr);
            _exit(Malloc == HostMalloc ? 0 : 1);
        },
        ::testing::ExitedWithCode(0), "");
    unsetenv(HostAllocator);
}

TEST(FreedKey, TheWatchSees)
{
    Folder Files;
    const Identity Id("RSA");
    const auto KeyFile = Files.File("key.pem", Id.KeyPem);
    Id.Watch();
    EXPECT_GT(
        FreedWithKey([&] {
            FILE* Handle = fopen(KeyFile.c_str(), "rb");
            char Line[128];
            while (fgets(Line, sizeof(Line), Handle) != nullptr) {
            }
            fclose(Handle);
        }),
        0);
}

//
// The two loads against OpenSSL's own.
//

typedef int (*CredentialFileLoad)(SSL_CTX*, const char*);

static int
OpenSslPrivateKeyFile(
    SSL_CTX* Ctx,
    const char* Path
    )
{
    return SSL_CTX_use_PrivateKey_file(Ctx, Path, SSL_FILETYPE_PEM);
}

struct Outcome {
    int Result;
    int ChainLength;
    int KeyMatches;
    bool Reason; // An error is on the queue.
};

//
// Runs Load on a context of its own, one that holds Key when there is one. With
// PipeContent the path is a pipe that is fed once.
//
static Outcome
RunLoad(
    CredentialFileLoad Load,
    EVP_PKEY* Key,
    const std::string& Path,
    const std::string* PipeContent,
    const char* Password = nullptr
    )
{
    SSL_CTX* Ctx = SSL_CTX_new(TLS_method());
    SSL_CTX_set_default_passwd_cb_userdata(Ctx, const_cast<char*>(Password));
    if (Key != nullptr) {
        SSL_CTX_use_PrivateKey(Ctx, Key);
    }
    std::thread Writer;
    if (PipeContent != nullptr) {
        EXPECT_EQ(mkfifo(Path.c_str(), 0600), 0);
        Writer = std::thread([&] {
            FILE* Handle = fopen(Path.c_str(), "wb");
            fwrite(PipeContent->data(), 1, PipeContent->size(), Handle);
            fclose(Handle);
        });
    }
    ERR_clear_error();
    Outcome Result = {};
    Result.Result = Load(Ctx, Path.c_str());
    Result.Reason = ERR_peek_error() != 0;
    if (PipeContent != nullptr) {
        const int Release = open(Path.c_str(), O_RDONLY | O_NONBLOCK); // Frees a writer nobody read from.
        Writer.join();
        close(Release);
        unlink(Path.c_str());
    }
    STACK_OF(X509)* Chain = nullptr;
    SSL_CTX_get0_chain_certs(Ctx, &Chain);
    Result.ChainLength = Chain == nullptr ? 0 : sk_X509_num(Chain);
    Result.KeyMatches = SSL_CTX_check_private_key(Ctx);
    ERR_clear_error();
    SSL_CTX_free(Ctx);
    return Result;
}

static void
ExpectSameResult(
    CredentialFileLoad Ours,
    CredentialFileLoad OpenSsl,
    EVP_PKEY* Key,
    const std::string& Path,
    const std::string* PipeContent = nullptr,
    const char* Password = nullptr
    )
{
    SCOPED_TRACE(Path);
    const Outcome Expected = RunLoad(OpenSsl, Key, Path, PipeContent, Password);
    const Outcome Actual = RunLoad(Ours, Key, Path, PipeContent, Password);
    EXPECT_EQ(Actual.Result, Expected.Result);
    EXPECT_EQ(Actual.ChainLength, Expected.ChainLength);
    EXPECT_EQ(Actual.KeyMatches, Expected.KeyMatches);
    EXPECT_EQ(Actual.Reason, Expected.Reason);
    if (Actual.Result != 1) {
        EXPECT_TRUE(Actual.Reason);
    }
}

static int
EncodeCertificate(
    const void* Cert,
    unsigned char** Out
    )
{
    return i2d_X509(static_cast<const X509*>(Cert), Out);
}

static std::string
ProtectedCertificate(
    const X509* Cert,
    const char* Password
    )
{
    BIO* Bio = BIO_new(BIO_s_mem());
    PEM_ASN1_write_bio(
        EncodeCertificate, PEM_STRING_X509, Bio, Cert, EVP_aes_256_cbc(),
        (const unsigned char*)Password, (int)strlen(Password), nullptr, nullptr);
    return Contents(Bio);
}

//
// A certificate block can be protected too: the context's password callback, here
// OpenSSL's own over the user data, opens it.
//
TEST(FreedKey, ProtectedCertificateBlocks)
{
    Folder Files;
    const Identity Id("RSA");
    const Identity Other("RSA");
    const std::string Paths[] = {
        Files.File("leaf.pem", ProtectedCertificate(Id.Cert, "secret") + Other.CertPem),
        Files.File("issuer.pem", Id.CertPem + ProtectedCertificate(Other.Cert, "secret")),
    };
    for (const auto& Path : Paths) {
        ExpectSameResult(CxPlatTlsUseCertificateChainFile, SSL_CTX_use_certificate_chain_file, Id.Key, Path, nullptr, "secret");
        const Outcome Actual = RunLoad(CxPlatTlsUseCertificateChainFile, Id.Key, Path, nullptr, "secret");
        EXPECT_EQ(Actual.Result, 1);
        EXPECT_EQ(Actual.ChainLength, 1);
    }
}

TEST(FreedKey, AnOlderErrorDoesNotFailTheChain)
{
    Folder Files;
    const Identity Id("RSA");
    const auto Path = Files.File("chain.pem", Id.CertPem);
    //
    // No key on the context: with one, setting the certificate empties the
    // error queue by itself.
    //
    SSL_CTX* Ctx = SSL_CTX_new(TLS_method());
    ERR_raise(ERR_LIB_SSL, ERR_R_SYS_LIB); // Left by something before the load.
    EXPECT_EQ(CxPlatTlsUseCertificateChainFile(Ctx, Path.c_str()), 1);
    ERR_clear_error();
    SSL_CTX_free(Ctx);
}

TEST(FreedKey, SameResultAsOpenSsl)
{
    Folder Files;
    const Identity Id("RSA");
    const Identity Other("RSA");
    const std::string Chain = Id.CertPem + Other.CertPem + Other.CertPem;
    const std::string Paths[] = {
        Files.File("one.pem", Id.CertPem),
        Files.File("three.pem", Chain),
        Files.Path + "/missing.pem",
        Files.Path,
        Files.File("empty.pem", ""),
        Files.File("key.pem", Id.KeyPem),
        Files.File("cut.pem", Id.CertPem + Other.CertPem.substr(0, Other.CertPem.size() / 2)),
        Files.File("another.pem", Other.CertPem), // Not the certificate of the context's key.
    };
    for (const auto& Path : Paths) {
        ExpectSameResult(CxPlatTlsUseCertificateChainFile, SSL_CTX_use_certificate_chain_file, Id.Key, Path);
        ExpectSameResult(CxPlatTlsUsePrivateKeyFile, OpenSslPrivateKeyFile, nullptr, Path);
    }
    const std::string Pipe = Files.Path + "/pipe";
    ExpectSameResult(CxPlatTlsUseCertificateChainFile, SSL_CTX_use_certificate_chain_file, Id.Key, Pipe, &Chain);
    ExpectSameResult(CxPlatTlsUsePrivateKeyFile, OpenSslPrivateKeyFile, nullptr, Pipe, &Id.KeyPem);
}

int main(int argc, char** argv) {
    if (getenv(HostAllocator) != nullptr && !CRYPTO_set_mem_functions(HostMalloc, HostRealloc, HostFree)) {
        return 1;
    }
    //
    // Before anything here calls OpenSSL: MsQuic installs its allocator only if
    // nothing has allocated yet.
    //
    CxPlatSystemLoad();
    if (QUIC_FAILED(CxPlatInitialize())) {
        return 1;
    }
    ::testing::InitGoogleTest(&argc, argv);
    const int Result = RUN_ALL_TESTS();
    CxPlatUninitialize();
    CxPlatSystemUnload();
    return Result;
}
