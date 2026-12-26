#include <arpa/inet.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int select_axp(SSL *ssl, const unsigned char **out, unsigned char *out_len,
                      const unsigned char *offered, unsigned int offered_len, void *arg)
{
    const char *alpn = arg;
    size_t len = strlen(alpn);
    (void)ssl;
    if (offered_len != len + 1 || offered[0] != len
        || memcmp(offered + 1, alpn, len) != 0)
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    *out = offered + 1;
    *out_len = offered[0];
    return SSL_TLSEXT_ERR_OK;
}

int main(int argc, char **argv)
{
    struct sockaddr_in local = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    socklen_t local_len = sizeof(local);
    SSL_CTX *ctx = NULL;
    SSL *listener = NULL, *conn = NULL, *request = NULL, *reply = NULL;
    X509 *peer = NULL;
    unsigned char packet[20], extra;
    size_t count = 0, offset = 0;
    int fd = -1, result = EXIT_FAILURE;
    const char *stage = "configure server";

    if (argc != 2)
        return EXIT_FAILURE;
    ctx = SSL_CTX_new(OSSL_QUIC_server_method());
    if (ctx == NULL
        || !SSL_CTX_use_certificate_chain_file(ctx, "server.pem")
        || !SSL_CTX_use_PrivateKey_file(ctx, "server-key.pem", SSL_FILETYPE_PEM)
        || !SSL_CTX_check_private_key(ctx)
        || !SSL_CTX_load_verify_locations(ctx, "ca.pem", NULL)
        || !SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768")
        || !SSL_CTX_set1_sigalgs_list(ctx, "mldsa65")
        || !SSL_CTX_set_num_tickets(ctx, 0))
        goto done;
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    SSL_CTX_set_alpn_select_cb(ctx, select_axp, argv[1]);

    stage = "listen on loopback";
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0 || bind(fd, (const struct sockaddr *)&local, sizeof(local)) != 0
        || getsockname(fd, (struct sockaddr *)&local, &local_len) != 0)
        goto done;
    listener = SSL_new_listener(ctx, 0);
    if (listener == NULL || !SSL_set_fd(listener, fd) || !SSL_listen(listener))
        goto done;
    printf("%u\n", (unsigned int)ntohs(local.sin_port));
    fflush(stdout);

    stage = "accept authenticated QUIC connection";
    conn = SSL_accept_connection(listener, 0);
    if (conn == NULL || !SSL_set_default_stream_mode(conn, SSL_DEFAULT_STREAM_MODE_NONE)
        || !SSL_set_incoming_stream_policy(conn, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0))
        goto done;
    stage = "read client unidirectional stream";
    request = SSL_accept_stream(conn, 0);
    if (request == NULL)
        goto done;
    peer = SSL_get1_peer_certificate(conn);
    if (peer == NULL || SSL_get_verify_result(conn) != X509_V_OK
        || X509_check_host(peer, "client.axp.test", 0, 0, NULL) != 1)
        goto done;
    while (offset < sizeof(packet)) {
        if (!SSL_read_ex(request, packet + offset, sizeof(packet) - offset, &count))
            goto done;
        offset += count;
    }
    if (SSL_read_ex(request, &extra, 1, &count) || SSL_get_error(request, 0) != SSL_ERROR_ZERO_RETURN)
        goto done;

    stage = "echo packet on a server unidirectional stream";
    reply = SSL_new_stream(conn, SSL_STREAM_FLAG_UNI);
    if (reply == NULL || !SSL_write_ex(reply, packet, sizeof(packet), &count)
        || count != sizeof(packet) || !SSL_stream_conclude(reply, 0))
        goto done;
    stage = "finish QUIC connection";
    if (SSL_shutdown(conn) < 0)
        goto done;
    result = EXIT_SUCCESS;

done:
    if (result != EXIT_SUCCESS) {
        fprintf(stderr, "OpenSSL QUIC server failed to %s\n", stage);
        ERR_print_errors_fp(stderr);
    }
    X509_free(peer);
    SSL_free(reply);
    SSL_free(request);
    SSL_free(conn);
    SSL_free(listener);
    SSL_CTX_free(ctx);
    if (fd >= 0)
        close(fd);
    return result;
}
