import socket
import struct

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


def make_ack(seq):
    data = b"ACK!"  # 4 bytes
    flag = FLAG_ACK
    c = checksum_make(data, seq, flag)
    return struct.pack(packet_format, data, seq, flag, c)


def main():
    ip = "127.0.0.1"
    port = 9999

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, port))

    print("[SERVER] Running on", ip, port)

    expected_seq = 0
    last_ack = 255  # just random start

    while True:
        pkt, addr = s.recvfrom(2048)

        if len(pkt) != packet_size:
            print("[SERVER] wrong packet size")
            continue

        data, seq, flag, csum = struct.unpack(packet_format, pkt)

        if flag != FLAG_DATA:
            continue

        print("\n[SERVER] got packet seq =", seq, "data =", data.decode(errors="ignore"))

        # check corruption
        if checksum_check(data, seq, flag, csum) == False:
            print("[SERVER] packet corrupted -> ignore it")
            # In this assignment, they said ignore corrupted packet
            continue

        # check order
        if seq == expected_seq:
            print("[SERVER] packet OK and in order -> send ACK", seq)
            ack_pkt = make_ack(seq)
            s.sendto(ack_pkt, addr)

            last_ack = seq
            expected_seq = (expected_seq + 1) % 4  # because seq numbers should be N+1 = 4

        else:
            print("[SERVER] out of order -> ignore")
            # some teachers like resending last ack, but pdf says ignore
            # we will ignore


if __name__ == "__main__":
    main()
