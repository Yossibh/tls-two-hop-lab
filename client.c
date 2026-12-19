// Fixed one-request TLS client for the loopback fixture only.
#include <arpa/inet.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) { \
    fprintf(stderr, "Failed: %s\n", #expr); ERR_print_errors_fp(stderr); \
    return 1; } } while (0)

int main(int argc, char **argv) {
    CHECK(argc == 5);
    alarm(10);
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    CHECK(ctx);
    CHECK(SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION));
    CHECK(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION));
    CHECK(SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384"));
    CHECK(SSL_CTX_set1_groups_list(ctx, argv[2]));
    CHECK(SSL_CTX_load_verify_locations(ctx, argv[3], NULL));
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    SSL *tls = SSL_new(ctx);
    CHECK(tls);
    CHECK(SSL_set1_host(tls, argv[4]));
    CHECK(SSL_set_tlsext_host_name(tls, argv[4]));

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET,
        .sin_port = htons(atoi(argv[1])), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    CHECK(fd >= 0 && connect(fd, (struct sockaddr *)&addr, sizeof addr) == 0);
    CHECK(SSL_set_fd(tls, fd));
    CHECK(SSL_connect(tls) == 1 && SSL_get_verify_result(tls) == X509_V_OK);
    const char *group = SSL_get0_group_name(tls);
    CHECK(group);
    printf("%s %s %s\n", group, SSL_get_cipher_name(tls), OpenSSL_version(OPENSSL_VERSION));

    char buf[4096];
    size_t n = fread(buf, 1, sizeof buf, stdin);
    CHECK(n && n < sizeof buf && !ferror(stdin));
    CHECK(SSL_write(tls, buf, (int)n) == (int)n);
    int count;
    while ((count = SSL_read(tls, buf, sizeof buf)) > 0)
        CHECK(fwrite(buf, 1, count, stdout) == (size_t)count);
    CHECK(SSL_get_error(tls, count) == SSL_ERROR_ZERO_RETURN);
    CHECK(SSL_shutdown(tls) == 1);
    SSL_free(tls);
    SSL_CTX_free(ctx);
    close(fd);
    return 0;
}
