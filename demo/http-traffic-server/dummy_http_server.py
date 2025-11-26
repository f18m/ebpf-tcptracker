#
# REMEMBER: to be able to bind a server at ports < 1024 this app needs root permissions!
#


import http.server
import socketserver
import os

PORT = 80

Handler = http.server.SimpleHTTPRequestHandler

with socketserver.TCPServer(("", PORT), Handler) as httpd:
    print(f"Dummy HTTP server serving at port {PORT}, with PID {os.getpid()}")
    httpd.serve_forever()
