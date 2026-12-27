#include <arpa/inet.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const unsigned char ipv4[] = {
    0x45, 0, 0, 20, 0, 0, 0, 0, 64, 59, 0xf6, 0xab, 192, 0, 2, 1, 192, 0, 2, 2,
};
static const unsigned char ipv6[] = {
    0x60, 0, 0, 0, 0, 0, 59, 64,
    0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
};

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

static int send_packet(SSL *conn, const unsigned char *packet, size_t len)
{
    SSL *stream = SSL_new_stream(conn, SSL_STREAM_FLAG_UNI);
    size_t written = 0;
    int ok = stream != NULL && SSL_write_ex(stream, packet, len, &written)
        && written == len && SSL_stream_conclude(stream, 0);
    SSL_free(stream);
    return ok;
}

static int receive_packet(SSL *conn, const unsigned char *expected, size_t len)
{
    SSL *stream = SSL_accept_stream(conn, 0);
    unsigned char packet[sizeof(ipv6)], extra;
    size_t count = 0, offset = 0;
    int ok = 0;
    if (stream == NULL || SSL_get_stream_type(stream) != SSL_STREAM_TYPE_READ || len > sizeof(packet))
        goto done;
    while (offset < len) {
        if (!SSL_read_ex(stream, packet + offset, len - offset, &count) || count == 0)
            goto done;
        offset += count;
    }
    ok = !SSL_read_ex(stream, &extra, 1, &count)
        && SSL_get_error(stream, 0) == SSL_ERROR_ZERO_RETURN
        && memcmp(packet, expected, len) == 0;
done:
    SSL_free(stream);
    return ok;
}

static int exchange_packet(SSL *conn, int serving, const unsigned char *packet, size_t len)
{
    if (serving)
        return receive_packet(conn, packet, len) && send_packet(conn, packet, len);
    return send_packet(conn, packet, len) && receive_packet(conn, packet, len);
}

int main(int argc, char **argv)
{
    struct sockaddr_in local = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    socklen_t local_len = sizeof(local);
    SSL_CTX *ctx = NULL;
    SSL *listener = NULL, *conn = NULL;
    BIO_ADDR *address = NULL;
    X509 *peer = NULL;
    unsigned char offered[256];
    int fd = -1, result = EXIT_FAILURE;
    const char *stage = "configure peer";

    if (argc != 2 && argc != 3)
        return EXIT_FAILURE;
    int serving = argc == 2;
    const char *peer_name = serving ? "client.axp.test" : "server.axp.test";
    const char *cert_file = serving ? "server.pem" : "client.pem";
    const char *key_file = serving ? "server-key.pem" : "client-key.pem";
    ctx = SSL_CTX_new(serving ? OSSL_QUIC_server_method() : OSSL_QUIC_client_method());
    if (ctx == NULL
        || !SSL_CTX_use_certificate_chain_file(ctx, cert_file)
        || !SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM)
        || !SSL_CTX_check_private_key(ctx)
        || !SSL_CTX_load_verify_locations(ctx, "ca.pem", NULL)
        || !SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768")
        || !SSL_CTX_set1_sigalgs_list(ctx, "mldsa65")
        || !SSL_CTX_set_num_tickets(ctx, 0))
        goto done;
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | (serving ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0), NULL);

    stage = "bind loopback socket";
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0 || bind(fd, (const struct sockaddr *)&local, sizeof(local)) != 0
        || getsockname(fd, (struct sockaddr *)&local, &local_len) != 0)
        goto done;
    if (serving) {
        SSL_CTX_set_alpn_select_cb(ctx, select_axp, argv[1]);
        stage = "listen on loopback";
        listener = SSL_new_listener(ctx, 0);
        if (listener == NULL || !SSL_set_fd(listener, fd) || !SSL_listen(listener))
            goto done;
        printf("%u\n", (unsigned int)ntohs(local.sin_port));
        fflush(stdout);
        stage = "accept authenticated QUIC connection";
        conn = SSL_accept_connection(listener, 0);
    } else {
        stage = "dial authenticated QUIC connection";
        char *end;
        unsigned long port = strtoul(argv[2], &end, 10);
        size_t alpn_len = strlen(argv[1]);
        if (*end != '\0' || port == 0 || port > 65535 || alpn_len == 0 || alpn_len > 255)
            goto done;
        offered[0] = (unsigned char)alpn_len;
        memcpy(offered + 1, argv[1], alpn_len);
        conn = SSL_new(ctx);
        address = BIO_ADDR_new();
        if (conn == NULL || address == NULL || !SSL_set_fd(conn, fd)
            || !BIO_ADDR_rawmake(address, AF_INET, &local.sin_addr, sizeof(local.sin_addr), htons(port))
            || !SSL_set1_initial_peer_addr(conn, address)
            || !SSL_set_tlsext_host_name(conn, peer_name) || !SSL_set1_host(conn, peer_name)
            || SSL_set_alpn_protos(conn, offered, (unsigned int)(alpn_len + 1)) != 0)
            goto done;
    }
    if (conn == NULL || !SSL_set_default_stream_mode(conn, SSL_DEFAULT_STREAM_MODE_NONE)
        || !SSL_set_incoming_stream_policy(conn, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0)
        || (serving ? SSL_do_handshake(conn) : SSL_connect(conn)) != 1)
        goto done;
    stage = "verify peer identity and ALPN";
    const unsigned char *selected;
    unsigned int selected_len;
    SSL_get0_alpn_selected(conn, &selected, &selected_len);
    peer = SSL_get1_peer_certificate(conn);
    if (peer == NULL || SSL_get_verify_result(conn) != X509_V_OK
        || X509_check_host(peer, peer_name, 0, 0, NULL) != 1
        || selected_len != strlen(argv[1]) || memcmp(selected, argv[1], selected_len) != 0)
        goto done;

    stage = "exchange IPv4 and IPv6 on separate unidirectional streams";
    if (!exchange_packet(conn, serving, ipv4, sizeof(ipv4))
        || !exchange_packet(conn, serving, ipv6, sizeof(ipv6)))
        goto done;
    stage = "finish QUIC connection";
    if (SSL_shutdown(conn) < 0)
        goto done;
    result = EXIT_SUCCESS;

done:
    if (result != EXIT_SUCCESS) {
        fprintf(stderr, "OpenSSL QUIC peer failed to %s\n", stage);
        ERR_print_errors_fp(stderr);
    }
    X509_free(peer);
    BIO_ADDR_free(address);
    SSL_free(conn);
    SSL_free(listener);
    SSL_CTX_free(ctx);
    if (fd >= 0)
        close(fd);
    return result;
}
