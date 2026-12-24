/* A TLS server on OpenSSL that answers one extension with any body, whatever the
 * client sent in it, and otherwise knows nothing of it:
 *
 *   answering_server PEM VERSION EXTENSION CONTEXT HEX
 *
 * VERSION is 2 or 3 for TLS 1.2 or 1.3, CONTEXT an SSL_EXT_ number. It prints its
 * port and answers every request with 20000 bytes, in records as large as can be.
 */
#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static unsigned char body[256];
static size_t body_size;

static int add(SSL *ssl, unsigned int type, unsigned int context, const unsigned char **out,
               size_t *size, X509 *certificate, size_t index, int *alert, void *arg) {
    *out = body;
    *size = body_size;
    /* Only with the server's own certificate, not its issuers'. */
    return index == 0;
}

static int parse(SSL *ssl, unsigned int type, unsigned int context, const unsigned char *in,
                 size_t size, X509 *certificate, size_t index, int *alert, void *arg) {
    return 1;
}

static int choose(SSL *ssl, const unsigned char **out, unsigned char *size, const unsigned char *in,
                  unsigned int in_size, void *arg) {
    static const unsigned char ours[] = "\x02h2\x08http/1.1";
    int found = SSL_select_next_proto((unsigned char **)out, size, ours, sizeof ours - 1, in, in_size);
    return found == OPENSSL_NPN_NEGOTIATED ? SSL_TLSEXT_ERR_OK : SSL_TLSEXT_ERR_NOACK;
}

int main(int count, char **args) {
    if (count != 6) return 2;
    int version = args[2][0] == '2' ? TLS1_2_VERSION : TLS1_3_VERSION;
    for (const char *hex = args[5]; hex[0] && hex[1]; hex += 2)
        sscanf(hex, "%2hhx", &body[body_size++]);

    SSL_CTX *context = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_min_proto_version(context, version);
    SSL_CTX_set_max_proto_version(context, version);
    SSL_CTX_set_alpn_select_cb(context, choose, NULL);
    if (SSL_CTX_use_certificate_chain_file(context, args[1]) != 1 ||
        SSL_CTX_use_PrivateKey_file(context, args[1], SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_add_custom_ext(context, atoi(args[3]), SSL_EXT_CLIENT_HELLO | atoi(args[4]), add,
                               NULL, NULL, parse, NULL) != 1)
        return 3;

    int listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t size = sizeof address;
    if (bind(listener, (void *)&address, size) || listen(listener, 8) ||
        getsockname(listener, (void *)&address, &size))
        return 4;
    printf("ACCEPT 127.0.0.1:%d\n", ntohs(address.sin_port));
    fflush(stdout);

    static char answer[20000];
    memset(answer, 'x', sizeof answer);
    for (;;) {
        int peer = accept(listener, NULL, NULL);
        SSL *ssl = SSL_new(context);
        SSL_set_fd(ssl, peer);
        char request[18];
        if (SSL_accept(ssl) == 1 && SSL_read(ssl, request, sizeof request) > 0) {
            SSL_write(ssl, answer, sizeof answer);
            SSL_shutdown(ssl);
        }
        SSL_free(ssl);
        close(peer);
    }
}
