#include <pcap.h>
#include <stdio.h>
#include <stdint.h>
#include <arpa/inet.h>

#define ETHERTYPE_IP 0x0800
#define TCP_PROTOCOL 6

struct ethernet_header {
    uint8_t dst_mac[6];
    uint8_t src_mac[6];
    uint16_t type;
} __attribute__((packed));

struct ip_header {
    uint8_t ver_ihl;
    uint8_t tos;
    uint16_t total_len;
    uint16_t id;
    uint16_t frag_offset;
    uint8_t ttl;
    uint8_t protocol;
    uint16_t checksum;
    uint32_t src_ip;
    uint32_t dst_ip;
} __attribute__((packed));

struct tcp_header {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack;
    uint8_t offset;
    uint8_t flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgent;
} __attribute__((packed));

void print_mac(uint8_t* mac) {
    printf("%02x:%02x:%02x:%02x:%02x:%02x",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void print_packet(const u_char* packet, int packet_len) {
    struct ethernet_header* eth;
    struct ip_header* ip;
    struct tcp_header* tcp;

    int ip_header_len;
    int tcp_header_len;
    int payload_len;
    int print_len;
    const u_char* payload;

    if (packet_len < sizeof(struct ethernet_header)) {
        return;
    }

    eth = (struct ethernet_header*)packet;

    if (ntohs(eth->type) != ETHERTYPE_IP) {
        return;
    }

    if (packet_len < sizeof(struct ethernet_header) + sizeof(struct ip_header)) {
        return;
    }

    ip = (struct ip_header*)(packet + sizeof(struct ethernet_header));

    ip_header_len = (ip->ver_ihl & 0x0f) * 4;

    if (ip->protocol != TCP_PROTOCOL) {
        return;
    }

    if (packet_len < sizeof(struct ethernet_header) + ip_header_len + sizeof(struct tcp_header)) {
        return;
    }

    tcp = (struct tcp_header*)(packet + sizeof(struct ethernet_header) + ip_header_len);

    tcp_header_len = ((tcp->offset >> 4) & 0x0f) * 4;

    if (packet_len < sizeof(struct ethernet_header) + ip_header_len + tcp_header_len) {
        return;
    }

    payload = packet + sizeof(struct ethernet_header) + ip_header_len + tcp_header_len;
    payload_len = ntohs(ip->total_len) - ip_header_len - tcp_header_len;

    if (payload_len < 0) {
        return;
    }

    printf("src mac: ");
    print_mac(eth->src_mac);
    printf("\n");

    printf("dst mac: ");
    print_mac(eth->dst_mac);
    printf("\n");

    struct in_addr src_addr;
    struct in_addr dst_addr;

    src_addr.s_addr = ip->src_ip;
    dst_addr.s_addr = ip->dst_ip;

    printf("src ip: %s\n", inet_ntoa(src_addr));
    printf("dst ip: %s\n", inet_ntoa(dst_addr));

    printf("src port: %u\n", ntohs(tcp->src_port));
    printf("dst port: %u\n", ntohs(tcp->dst_port));

    printf("data: ");

    print_len = payload_len;

    if (print_len > 20) {
        print_len = 20;
    }

    for (int i = 0; i < print_len; i++) {
        printf("%02x ", payload[i]);
    }

    printf("\n\n");
}

int main(int argc, char* argv[]) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* handle;

    if (argc != 2) {
        printf("syntax: pcap-test <interface>\n");
        printf("sample: pcap-test wlan0\n");
        return 1;
    }

    handle = pcap_open_live(argv[1], BUFSIZ, 1, 1000, errbuf);

    if (handle == NULL) {
        printf("pcap_open_live error: %s\n", errbuf);
        return 1;
    }

    while (1) {
        struct pcap_pkthdr* header;
        const u_char* packet;

        int res = pcap_next_ex(handle, &header, &packet);

        if (res == 0) {
            continue;
        }

        if (res == -1 || res == -2) {
            break;
        }

        print_packet(packet, header->caplen);
    }

    pcap_close(handle);

    return 0;
}
