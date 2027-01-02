"""Forces one order of packets for the NAT new-connection-rate check.

`serve` answers one line on port 9200. `connect client` and `connect server` open
connections one after the other; the end they name closes first, the other 0.4 s
later. So the end that closes first also sends the last ACK, and when that is
lost, the other end sends its FIN again.
"""
import socket
import sys
import threading
import time

SERVER = ("198.18.10.254", 9200)
CONNECTIONS = 20
LATER = 0.4


def answer(connection):
    first = connection.recv(100)
    connection.sendall(b"answer\n")
    time.sleep(LATER if first == b"client\n" else 0)
    connection.close()


def ask(first, answers):
    with socket.create_connection(SERVER, timeout=5) as connection:
        connection.sendall(first.encode() + b"\n")
        answers.append(connection.recv(100))
        time.sleep(LATER if first == "server" else 0)


if sys.argv[1] == "serve":
    listener = socket.create_server(SERVER, backlog=100)
    while True:
        threading.Thread(target=answer, args=(listener.accept()[0],)).start()
answers: list[bytes] = []
for _ in range(CONNECTIONS):
    ask(sys.argv[2], answers)
    time.sleep(0.05)
print(answers.count(b"answer\n"))
