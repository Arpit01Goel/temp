import socket
import struct
import random
import string
import time

# Data(4) Seq(1) Flag(1) Checksum(2)
packet_format = "!4sBBH"
packet_size = struct.calcsize(packet_format)

FLAG_DATA = 1
FLAG_ACK = 2


def checksum_make(data, seq, flag):
    s = sum(data) + seq + flag
    return s & 0xFFFF


def checksum_check(data, seq, flag, recv_checksum):
    return checksum_make(data, seq, flag) == recv_checksum


def make_packet(data4, seq):
    flag = FLAG_DATA
    c = checksum_make(data4, seq, flag)
    return struct.pack(packet_format, data4, seq, flag, c)


def introduce_error(pkt):
    """
    Randomly lose or corrupt packets.
    """
    r = random.random()

    # 20% loss
    if r < 0.2:
        print("[CLIENT][UDT] packet LOST")
        return None

    # 20% corruption
    if r < 0.4:
        b = bytearray(pkt)
        i = random.randint(0, len(b) - 1)
        b[i] = (b[i] + 100) % 256
        print("[CLIENT][UDT] packet CORRUPTED")
        return bytes(b)

    return pkt


def make_random_data():
    text = ""
    for i in range(40):
        text += random.choice(string.ascii_uppercase)
    return text.encode()


def split_data(data):
    packets = []
    for i in range(0, 40, 4):
        packets.append(data[i:i+4])
    return packets


def rdt_send(sock, server, packets):
    window_size = 3
    seq_max = window_size + 1  # N+1 = 4

    base = 0
    next_seq = 0

    saved_packets = {}  # store packet bytes

    sock.settimeout(2)

    while base < len(packets):

        # send packets inside window
        while next_seq < base + window_size and next_seq < len(packets):
            seq_no = next_seq % seq_max
            pkt = make_packet(packets[next_seq], seq_no)
            saved_packets[next_seq] = pkt

            print("\n[CLIENT] send packet index", next_seq, "seq", seq_no, "data", packets[next_seq].decode())

            udt_pkt = introduce_error(pkt)
            if udt_pkt != None:
                sock.sendto(udt_pkt, server)

            next_seq += 1

        # wait for ack
        try:
            resp, _ = sock.recvfrom(2048)

            if len(resp) != packet_size:
                continue

            rdata, ackseq, rflag, rcsum = struct.unpack(packet_format, resp)

            if rflag != FLAG_ACK:
                continue

            if checksum_check(rdata, ackseq, rflag, rcsum) == False:
                print("[CLIENT] corrupted ACK ignored")
                continue

            print("[CLIENT] ACK received for seq", ackseq)

            # move base forward by 1 (simple way)
            base += 1

        except socket.timeout:
            print("\n[CLIENT] TIMEOUT -> resend window from base =", base)

            # retransmit all in window
            for i in range(base, next_seq):
                seq_no = i % seq_max
                print("[CLIENT] resend packet index", i, "seq", seq_no)

                pkt = saved_packets[i]
                udt_pkt = introduce_error(pkt)
                if udt_pkt != None:
                    sock.sendto(udt_pkt, server)


def main():
    server_ip = "127.0.0.1"
    server_port = 9999
    server = (server_ip, server_port)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    data = make_random_data()
    packets = split_data(data)

    print("[CLIENT] 40 bytes data =", data.decode())
    print("[CLIENT] total packets =", len(packets))

    rdt_send(sock, server, packets)

    print("\n[CLIENT] DONE SENDING ALL PACKETS")
    sock.close()


if __name__ == "__main__":
    main()
