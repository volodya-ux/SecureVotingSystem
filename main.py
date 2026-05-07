import ssl, os
from website import create_app


app = create_app()


if __name__ == "__main__":
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(
        certfile=os.path.join("certs", "main", "server.crt"),
        keyfile =os.path.join("certs", "main", "server.key")
    )
    app.run(host="0.0.0.0", port=5000, debug=True, ssl_context=context)


# if __name__ == '__main__':
#     app.run(debug=True)

