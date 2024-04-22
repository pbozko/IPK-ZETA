/**
 * Author:  Martin Božko
 * Login:   xbozko01
 * Date:    22.04.2024
 * Project: IPK-ZETA : Packet sniffer
*/

using namespace std;

// IO libraries
#include <iostream>
#include <iomanip>

// string libraries
#include <string>
#include <ctype.h>
#include <sstream>
#include <cstring>

// time libraries
#include <chrono>
#include <ctime>
#include <sys/time.h>

// signal library (Ctrl + C clean exit)
#include <csignal>

// networking libraries
#include <pcap.h>
#include <net/ethernet.h>
#include <netinet/ether.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip6.h>
#include <netinet/ip_icmp.h>
#include <netinet/icmp6.h>
#include <netinet/igmp.h>
#include <netinet/in.h>

/**
 * Global variables
*/
bool interface_flag = false;
string interface;

bool tcp_flag = false;
bool udp_flag = false;

bool port_flag = false;
int port_number;

bool source_flag = false;
int source_port_number;

bool destination_flag = false;
int destination_port_number;

bool icmp4_flag = false;
bool icmp6_flag = false;
bool ndp_flag = false;
bool mld_flag = false;
bool arp_flag = false;
bool igmp_flag = false;

bool packets_flag = false;
int number_of_packets = 1;

/**
 * @brief exits the application unsuccessfully, displaying a specified error message
*/
void exit_error(string error_message){
    cerr << error_message << endl;
    exit(EXIT_FAILURE);
}

/**
 * @brief exits the application successfully
*/
void exit_clean(int signal) {
    exit(EXIT_SUCCESS);
}

/**
 * @brief checks if every char in string is either numeric or '-' (for negative numbers)
*/
bool is_numeric(const string& str){
    for(char c : str){
        if(!isdigit(c) && c != '-'){
            return false;
        }
    }
    return true;
}

/**
 * @brief converts string to its integer representation, making use of is_numeric() function
*/
int convert_to_int(const string& str){
    if(!is_numeric(str)){
        throw invalid_argument("Non-numeric character found in parameter.\n");
    }

    return stoi(str);
}

/**
 * @brief prints --help command to standard output
*/
void print_help(){
    cout << "HELP:\n"
            "--interface | -i <interface> - specifies interface, leave empty for interface list.\n"
            "--tcp | -t     - enables display of TCP segments.\n"
            "--udp | -u     - enables display of UDP datagrams.\n"
            "--port | -p <number>   - extends TCP/UDP displaying based on port number.\n"
            "--port-destination <number>    - specified port number must be destination.\n"
            "--port-source <number>         - specified port number must be source.\n"
            "--icmp4    - display only ICMPv4 packets.\n"
            "--icmp6    - display only ICMPv6 echo request/response.\n"
            "--ndp      - dispaly only NDP packets.\n"
            "--mld      - display only MLD packets.\n"
            "--arp      - display only ARP frames.\n"
            "--igmp     - display only IGMP packets.\n"
            "-n <number> - number of packets to display.\n"
            "\n-h | --help to bring up this menu.\n";
    exit(EXIT_SUCCESS);
}

/**
 * @brief prints a list of interfaces found by pcap
*/
void print_interfaces(){
    char error_buffer[PCAP_ERRBUF_SIZE];
    pcap_if_t *interface_list;

    if(pcap_findalldevs(&interface_list, error_buffer) < 0){
        exit_error("Error encountered when obtaining device list.");
    }

    auto interface = interface_list;
    unsigned int index = 1;
    cout << "INTERFACE LIST:" << endl;
    while(interface->next != NULL){
        cout << index << ": " << interface->name << endl;
        interface = interface->next;
        index++;
    }

    exit(EXIT_SUCCESS);
}

/**
 * @brief checks if given flag has already been set
 * @param string flag_name Name of flag to be displayed in possible error
 * @param bool flag_value Value of the flag
*/
void check_argument_repetition(string flag_name, bool flag_value){
    if(flag_value){
        exit_error("Argument '" + flag_name + "' is set multiple times.");
    }
}

/**
 * @brief checks for possible conflicts in flags set by arguments
*/
void evaluate_argument_conflicts(){
    // missing interface
    if(!interface_flag){
        exit_error("Missing '--interface' argument (no network interface specififed).");
    }

    // --port but no L4 protocol specified
    if((port_flag || destination_flag || source_flag) && !tcp_flag && !udp_flag){
        exit_error("Port parameter set but no protocol specified.");
    }

    // specified source/destination port along with --port, making port useless, as it would be rendered as the other specified option
    if(port_flag && (destination_flag || source_flag)){
        exit_error("Redundant port number when source or destination specified.");
    }

    // port number out of range
    if(port_number < 0 || port_number > 65535){
        exit_error("Port number '" + to_string(port_number) + "' out of valid range <0-65535>.");
    } else if(destination_port_number < 0 || destination_port_number > 65535){
        exit_error("Port number '" + to_string(destination_port_number) + "' out of valid range <0-65535>.");
    } else if(source_port_number < 0 || source_port_number > 65535){
        exit_error("Port number '" + to_string(source_port_number) + "' out of valid range <0-65535>.");
    }

    // invalid number of packets
    if(number_of_packets < 0){
        exit_error("Invalid number of packets '" + to_string(number_of_packets) + "'.");
    }
}

/**
 * @brief parses string value to int while also looking for errors, used to clean up code
 * @param string &argument String value of argument to be parsed into int
 * @param char **argv List of arguments passed to program, used to look for argument parameter
 * @param int index Index of current argument, used in argument parsing function (saves a couple lines of code)
 * @return int String value parsed to int
*/
int set_value_int(const string &argument, char **argv, int *index){
    string parameter;
    int value;

    try{
        parameter = string(argv[*index + 1]);
    } catch(const exception &e){
        exit_error("'" + argument + "' is missing parameter.");
    } 
    try{
        value = convert_to_int(parameter);
    } catch(const exception &e){
        exit_error("Invalid '" + argument + "' parameter, could not convert '" + parameter + "' to integer.");
    }

    (*index)++;
    return value;
}

/**
 * @brief main argument parsing function
 * @param int argc Number of arguments passed to program
 * @param char **argv Array of arguments passed to program
*/
void parse_arguments(int argc, char **argv){
    // if no arguments were passed or only argument is --interface, print list of interfaces
    if(argc == 1 || (argc == 2 && (string(argv[1]) == "-i" || string(argv[1]) == "--interface"))){
        print_interfaces();
    }

    string argument, parameter;

    // all arguments are checked for --help argument for ease of program use
    for(int index = 1; index < argc; index++){
        argument = string(argv[index]);
        if(argument == "--help" || argument == "-h"){
            print_help();
        }
    }

    // iteration over all arguments
    for(int index = 1; index < argc; index++){
        argument = string(argv[index]);

        if(argument == "--interface" || argument == "-i"){
            // set interface
            // checks for multiple instances of the --interface argument
            check_argument_repetition(argument, interface_flag);
            // attempt to fetch --interface parameter
            try{
                interface = string(argv[index + 1]);
                // save information that --interface argument has been encountered
                interface_flag = true;
                index++;
            }catch(const exception &e){
                // argv out of range
                exit_error(argument + " is missing parameter.");
            }            

        } else if(argument == "--tcp" || argument == "-t"){
            // set TCP flag
            check_argument_repetition(argument, tcp_flag);
            tcp_flag = true;

        } else if(argument == "--udp" || argument == "-u"){
            // set UDP flag
            check_argument_repetition(argument, udp_flag);
            udp_flag = true;

        } else if(argument == "--port" || argument == "-p"){
            // set port flag and port number
            check_argument_repetition(argument, port_flag);
            port_number = set_value_int(argument, argv, &index);
            port_flag = true;

        } else if(argument == "--port-destination"){
            // set port destination flag and  number
            check_argument_repetition(argument, destination_flag);
            destination_port_number = set_value_int(argument, argv, &index);
            destination_flag = true;

        } else if(argument == "--port-source"){
            // set port source flag and number
            check_argument_repetition(argument, source_flag);
            source_port_number = set_value_int(argument, argv, &index);
            source_flag = true;

        } else if(argument == "--icmp4"){
            // set ICMPv4 flag
            check_argument_repetition(argument, icmp4_flag);
            icmp4_flag = true;

        } else if(argument == "--icmp6"){
            // set ICMPv6 flag
            check_argument_repetition(argument, icmp6_flag);
            icmp6_flag = true;

        } else if(argument == "--ndp"){
            // set NDP flag
            check_argument_repetition(argument, ndp_flag);
            ndp_flag = true;

        } else if(argument == "--mld"){
            // set MLD flag
            check_argument_repetition(argument, mld_flag);
            mld_flag = true;

        } else if(argument == "--arp"){
            // set ARP flag
            check_argument_repetition(argument, arp_flag);
            arp_flag = true;

        } else if(argument == "--igmp"){
            // set IGMP flag
            check_argument_repetition(argument, igmp_flag);
            igmp_flag = true;

        } else if(argument == "-n"){
            // set number of packets
            check_argument_repetition(argument, packets_flag);
            number_of_packets = set_value_int(argument, argv, &index);
            packets_flag = true;
        } else {
            // invalid argument case
            exit_error("Invalid argument at index " + to_string(index) + ": '" + argument + "'");
        }
    }
    evaluate_argument_conflicts();
}
/**
 * @brief function to generate filter port string to be used in filtering
*/
string get_port_string(string port_type, int port_number){
    return " " + port_type + " " + to_string(port_number); 
}

/**
 * @brief creates and returns protocol filter string based on L4 flags
*/
string set_protocol_string(string protocol_name){
    string protocol_string = "";
    
    protocol_string += protocol_name;
    if(port_flag){
        protocol_string += get_port_string("port", port_number);
    } else if(source_flag && destination_flag){
        protocol_string += get_port_string("src port", source_port_number) + " and " + protocol_name + get_port_string("dst port", destination_port_number);
    } else if(source_flag){
        protocol_string += get_port_string("src port", source_port_number);
    } else if(destination_flag){
        protocol_string += get_port_string("dst port", destination_port_number);
    }

    protocol_string += " or ";
    return protocol_string;
}

/**
 * @brief main filter string creation function to be used in pcap filter compiling
 * @return string Full filter string based on argument flags
*/
string set_packet_filter(){
    string filter_string = "";

    if(tcp_flag){
        filter_string += set_protocol_string("tcp");
    }

    if(udp_flag){
        filter_string += set_protocol_string("udp");
    }

    if(icmp4_flag){
        filter_string += "icmp or ";
    }

    if(icmp6_flag){
        filter_string += "icmp6[0] = 128 or icmp6[0] = 129 or ";
    }

    if(ndp_flag){
        filter_string += "icmp6[0] = 133 or icmp6[0] = 134 or icmp6[0] = 135 or icmp6[0] = 136 or icmp6[0] = 137 or";
    }

    if(mld_flag){
        filter_string += "icmp6[0] = 130 or icmp6[0] = 131 or icmp6[0] = 132 or ";
    }

    if(arp_flag){
        filter_string += "arp or ";
    }

    if(igmp_flag){
        filter_string += "igmp or ";
    }

    // "or" is present at the end of the string in all cases, should be deleted, unless no filter arguments were set
    if(filter_string != ""){
        filter_string.erase(filter_string.end() - 3, filter_string.end());
    }

    return filter_string;
}

/**
 * @brief converts timeval structure to RFC3339 format
 * @param timeval time_value Time value structure to be converted
 * @return string String in RFC3339 format
*/
string timeval_to_rfc3339(const timeval& time_value) {
    // namespace for cleaner code
    using namespace std::chrono;

    // create time point object from timeval seconds and microseconds
    system_clock::time_point time_point = system_clock::from_time_t(time_value.tv_sec) + microseconds(time_value.tv_usec);

    // extract milliseconds from time point object
    auto milli_seconds = duration_cast<milliseconds>(time_point.time_since_epoch()).count() % 1000;

    // Convert system_clock time_point to time_t
    time_t c_now = system_clock::to_time_t(time_point);

    // Format RFC 3339 timestamp
    stringstream ss;
    ss << put_time(gmtime(&c_now), "%FT%T") << '.' << setfill('0') << setw(3) << milli_seconds << 'Z';
    return ss.str();
}

// function imported from ipv6.c networking library, extending address-to-char parsing for IPv6 addresses
// found at: https://dox.ipxe.org/ipv6_8c_source.html
char *inet6_ntoa ( const struct in6_addr *in ){
         static char buf[41]; /* ":xxxx:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx:xxxx" */
         char *out = buf;
         char *longest_start = NULL;
         char *start = NULL;
         int longest_len = 1;
         int len = 0;
         char *dest;
         unsigned int i;
         uint16_t value;
 
         /* Format address, keeping track of longest run of zeros */
         for ( i = 0 ; i < ( sizeof ( in->s6_addr16 ) /
                             sizeof ( in->s6_addr16[0] ) ) ; i++ ) {
                 value = ntohs ( in->s6_addr16[i] );
                 if ( value == 0 ) {
                         if ( len++ == 0 )
                                 start = out;
                         if ( len > longest_len ) {
                                 longest_start = start;
                                 longest_len = len;
                         }
                 } else {
                         len = 0;
                 }
                 out += sprintf ( out, ":%x", value );
         }
 
         /* Abbreviate longest run of zeros, if applicable */
         if ( longest_start ) {
                 dest = strcpy ( ( longest_start + 1 ),
                                 ( longest_start + ( 2 * longest_len ) ) );
                 if ( dest[0] == '\0' )
                         dest[1] = '\0';
                 dest[0] = ':';
         }
         return ( ( longest_start == buf ) ? buf : ( buf + 1 ) );
 }

/**
 * @brief function to determine whether a hex value has a printable ASCII character
*/
bool is_printable(int hex_value){
    return hex_value >= 0x20 && hex_value <= 0x7E;
}

/**
 * @brief prints contents of packet
 * @param u_char *packet_pointer Pointer to packet body
 * @param int packet_length Length of captured packet
*/
void print_byte_offset(const u_char *packet_pointer, const int packet_length){
    // buffer array to host ASCII characters before printing, 
    unsigned char ascii_buffer[17];

    if(packet_length < 0){
        exit_error("Invalid packet length");
    }


    int last_index = 0; // used when packet_length isnt divisible by 16
    bool not_first = false; // used to delay first buffer dump
    for(int index = 0; index < packet_length; index++){
        if((index % 16) == 0){
            if(not_first){
                // dump buffer every 16 values
                printf("%s\n", ascii_buffer);
            }
            // byte_offset
            printf("0x%04x: ", index);
        }

        // byte_offset_hexa
        printf("%02x ", packet_pointer[index]);

        // byte_offset_ascii added to ascii buffer
        if(is_printable(packet_pointer[index])){
            ascii_buffer[index % 16] = packet_pointer[index];
        } else{
            ascii_buffer[index % 16] = '.';
        }
        ascii_buffer[(index % 16) + 1] = '\0'; // terminate string / reset for next iteration
        not_first = true;
        last_index = index % 16;
    }

    // print empty spaces for clean output
    for(; last_index < 15; last_index++){
        printf("   ");
    }
    printf("%s\n", ascii_buffer);
    printf("\n\n");
}

/**
 * @brief prints packet info
 * @param pcap_pkthdr *header Pointer to header of packet to be passed to print_byte_offset function
 * @param u_char *packet Pointer to packet body to be passed to print_byte_offset function
 * @param rest is self explanatory
*/
void print_packet(const struct pcap_pkthdr *header, const u_char *packet, string timestamp, string mac_source_address, string mac_destination_address, 
                int frame_length, string ip_source_address, string ip_destination_address, string source_port, string destination_port, 
                string packet_type, string extra_info){
    cout << "timestamp: " << timestamp.data() << endl;
    cout << "src MAC: "<< mac_source_address << endl;
    cout << "dst MAC: "<< mac_destination_address << endl;
    cout << "frame length: " << frame_length << endl;
    cout << "src IP: " << ip_source_address << endl;
    cout << "dst IP: " << ip_destination_address << endl;
    cout << "src port: " << source_port << endl;
    cout << "dst port: " << destination_port << endl;
    cout << "packet type: " << packet_type << endl;
    if(extra_info != "")
        cout << "extra packet info: " << extra_info << endl;
    cout << endl;
    print_byte_offset(packet, header->caplen);
}

/**
 * @brief main packet handling function
 * @param u_char *user Unused, required by pcap_loop() handling callback
 * @param pcap_pkthdr *header Pointer to header of packet to access its length and timestamp
 * @param u_char *packet Pointer to packet body, for parsing based on protocol
*/
void handle_packets(u_char *user, const struct pcap_pkthdr *header, const u_char *packet){
    // timestamp parsing
    string timestamp = timeval_to_rfc3339(header->ts);
    // packet type initialization
    string packet_type = "";

    // setting ethernet header to the start of packet pointer
    struct ether_header *ethernet_header = (struct ether_header *)packet;
    // setting srs & dst MAC addresses from ethernet header
    string mac_source_address = ether_ntoa((const struct ether_addr *)&ethernet_header->ether_shost);
    string mac_destination_address = ether_ntoa((const struct ether_addr *)&ethernet_header->ether_dhost);
    bpf_u_int32 frame_length = header->len;

    // IP structures
    struct ip *ip_header;
    string ip_source_address;
    string ip_destination_address;
    uint8_t ip_protocol;

    // IPv6 structures
    struct ip6_hdr *ipv6_header;
    string ipv6_source_address;
    string ipv6_destination_address;
    uint8_t ipv6_protocol;

    // TCP structures
    struct tcphdr *tcp_header;
    uint16_t tcp_source_port;
    uint16_t tcp_destination_port;

    // UDP structures
    struct udphdr *udp_header;
    uint16_t udp_source_port;
    uint16_t udp_destination_port;

    // ICMP structures
    struct icmphdr *icmp_header;
    string icmp_type;

    // IGMP structures
    struct igmp *igmp_header;
    struct in_addr igmp_group;

    // ICMPv6 structures
    struct icmp6_hdr *icmp6_header;
    uint8_t icmp6_type;

    // switching based on ethernet type obtained from ethernet header
    uint16_t ethernet_type = ntohs(ethernet_header->ether_type);
    switch(ethernet_type){
        // case for IPv4
        case ETHERTYPE_IP:
            // move new header to end of ethernet header
            ip_header = (struct ip *)(packet + sizeof(struct ether_header));
            // set src & dst IP addresses
            ip_source_address = inet_ntoa(ip_header->ip_src);
            ip_destination_address = inet_ntoa(ip_header->ip_dst);
            // set packet type
            packet_type = "IP";

            // switch based on IP protocol
            ip_protocol = ip_header->ip_p;
            switch(ip_protocol){
                case IPPROTO_TCP:
                    // move new header to end of IP header
                    tcp_header = (struct tcphdr *)(packet + (ip_header->ip_hl * 4) + sizeof(struct ethhdr));
                    // set TCP src & dst ports
                    tcp_source_port = tcp_header->th_sport;
                    tcp_destination_port = tcp_header->th_dport;
                    // set packet type
                    packet_type = "TCP";

                    // print packet info and contents
                    print_packet(header, packet, timestamp, mac_source_address, mac_destination_address, frame_length, ip_source_address, ip_destination_address, to_string(tcp_source_port), to_string(tcp_destination_port), packet_type, "");
                    break;

                case IPPROTO_UDP:
                    // same as TCP
                    udp_header = (struct udphdr *)(packet + (ip_header->ip_hl * 4) + sizeof(struct ethhdr));
                    udp_source_port = udp_header->uh_sport;
                    udp_destination_port = udp_header->uh_dport;
                    packet_type = "UDP";

                    print_packet(header, packet, timestamp, mac_source_address, mac_destination_address, frame_length, ip_source_address, ip_destination_address, to_string(udp_source_port), to_string(udp_destination_port), packet_type, "");
                    break;

                case IPPROTO_ICMP:
                    // same, without obtaining port values, with obtaining ICMP type represented by an integer
                    // parsing of this type value is unfortunately not implemented
                    icmp_header = (struct icmphdr *)(packet + (ip_header->ip_hl * 4) + sizeof(struct ethhdr));
                    icmp_type = to_string(icmp_header->type);
                    packet_type = "ICMPv4";

                    print_packet(header, packet, timestamp, mac_source_address, mac_destination_address, frame_length, ip_source_address, ip_destination_address, "", "", packet_type, icmp_type);
                    break;

                case IPPROTO_IGMP:
                    // same, without port values, with obtaining IGMP group IP address
                    igmp_header = (struct igmp *)(packet + (ip_header->ip_hl * 4) + sizeof(struct ethhdr));
                    igmp_group = igmp_header->igmp_group;
                    igmp_group.s_addr = igmp_header->igmp_group.s_addr;
                    packet_type = "IGMP";

                    print_packet(header, packet, timestamp, mac_source_address, mac_destination_address, frame_length, ip_source_address, ip_destination_address, "", "", packet_type, inet_ntoa(igmp_group));
                    break;

                // default case for other protocols
                default:
                    print_packet(header, packet, timestamp, mac_source_address, mac_destination_address, frame_length, ip_source_address, ip_destination_address, "", "", packet_type, "");
                    break;
            }
            break;

        // case for IPv6
        case ETHERTYPE_IPV6:
            // move new header to end of ethernet header
            ipv6_header = (struct ip6_hdr *)(packet + sizeof(struct ether_header));
            // set src & dst IPv6 addresses
            ip_source_address = inet6_ntoa(&ipv6_header->ip6_src);
            ip_source_address = inet6_ntoa(&ipv6_header->ip6_dst);
            // set packet type
            packet_type = "IPv6";

            // switch based on IPv6 protocol
            ipv6_protocol = ipv6_header->ip6_ctlun.ip6_un1.ip6_un1_nxt; // IPv6 protocol is in next header of IPv6 header
            switch(ipv6_protocol){
                case IPPROTO_TCP:
                    // same as IPv4
                    tcp_header = (struct tcphdr *)(packet + sizeof(struct ip6_hdr));
                    tcp_source_port = tcp_header->th_sport;
                    tcp_destination_port = tcp_header->th_dport;
                    packet_type = "TCPv6";

                    print_packet(header, packet, timestamp, mac_source_address, mac_destination_address, frame_length, ipv6_source_address, ipv6_destination_address, to_string(tcp_source_port), to_string(tcp_destination_port), packet_type, "");
                    break;

                case IPPROTO_UDP:
                    // sme as IPv4
                    udp_header = (struct udphdr *)(packet + sizeof(struct ip6_hdr));
                    udp_source_port = udp_header->uh_sport;
                    udp_destination_port = udp_header->uh_dport;
                    packet_type = "UDPv6";

                    print_packet(header, packet, timestamp, mac_source_address, mac_destination_address, frame_length, ipv6_source_address, ipv6_destination_address, to_string(udp_source_port), to_string(udp_destination_port), packet_type, "");
                    break;

                case IPPROTO_ICMPV6:
                    icmp6_header = (struct icmp6_hdr *)(packet + sizeof(struct ip6_hdr));
                    icmp6_type = icmp6_header->icmp6_type;
                    packet_type = "ICMPv6";
                    // switch based on ICMPv6 type for more accurate display information 
                    switch(icmp6_type){
                        case ICMP6_ECHO_REQUEST:
                            packet_type = "ICMPv6 ECHO REQUEST";
                            break;
                        case ICMP6_ECHO_REPLY:
                            packet_type = "ICMPv6 ECHO REPLY";
                            break;

                        case MLD_LISTENER_QUERY:
                            packet_type = "MLD LISTENER QUERY";
                            break;
                        case MLD_LISTENER_REPORT:
                            packet_type = "MLD LISTENER REPORT";
                                break;
                        case MLD_LISTENER_REDUCTION:
                            break;

                        case ND_ROUTER_SOLICIT:
                            packet_type = "ND ROUTER SOLICIT";
                                break;
                        case ND_ROUTER_ADVERT:
                            packet_type = "ND ROUTER ADVERT";
                                break;
                        case ND_NEIGHBOR_SOLICIT:
                            packet_type = "ND NEIGHBOR SOLICIT";
                                break;
                        case ND_NEIGHBOR_ADVERT:
                            packet_type = "ND NEIGHBOR ADVERT";
                                break;
                        case ND_REDIRECT:
                            packet_type = "ND REDIRECT";
                            break;

                        default:
                            // leave packet type as ICMPv6
                            break;
                    }
                    // print ICMPv6 packet with proper packet type
                    print_packet(header, packet, timestamp, mac_source_address, mac_destination_address, frame_length, ipv6_source_address, ipv6_destination_address, "", "", packet_type, "");
                    break;
                
                // default case for other protocols
                default:
                    print_packet(header, packet, timestamp, mac_source_address, mac_destination_address, frame_length, ipv6_source_address, ipv6_destination_address, "", "", packet_type, "");
                    break;
            }
            break;

        // case for ARP
        case ETHERTYPE_ARP:
            packet_type = "ARP";
            print_packet(header, packet, timestamp, mac_source_address, mac_destination_address, frame_length, "", "", "", "", packet_type, "");
            break;

        // default case for other protocols
        default:
            packet_type = "UNKNOWN";
            print_packet(header, packet, timestamp, mac_source_address, mac_destination_address, frame_length, "", "", "", "", packet_type, "");
            break;
    }
} 

/**
 * @brief main 
 * @param int argc Number of passed arguments
 * @param char **argv Array of passed arguments
*/
int main(int argc, char **argv){
    // parses passed arguments, setting argument flags
    parse_arguments(argc, argv);

    // listens for Ctrl + C, exit clean if encountered
    signal(SIGINT, exit_clean);

    char error_buffer[PCAP_ERRBUF_SIZE]; // pcap error message buffer
    bpf_u_int32 net = 0;
    bpf_u_int32 mask = 0;
    struct bpf_program packet_filter; // structure to be used for packet filtering

    // obtains filter string
    string filter_string = set_packet_filter();
    // converts filter string to char*
    const char *filter = filter_string.c_str();
    // opens sniffing session on device specified by --interface, in promiscuous mode, with 1000ms timeout
    pcap_t *sniffer = pcap_open_live(interface.c_str(), BUFSIZ, 1, 1000, error_buffer);
    if(sniffer == NULL){
        exit_error("Error opening interface: " + string(error_buffer));
    }

    // checks if sniffing device is of ethernet type
    if(pcap_datalink(sniffer) != DLT_EN10MB && pcap_datalink(sniffer) != DLT_EN3MB){
        exit_error("Specified interface is not an ethernet device.");
    }

    // fetches netmask from interface
    if(pcap_lookupnet(interface.c_str(), &net, &mask, error_buffer) < 0){
        exit_error("Unable to fetch netmask from interface '" + interface + "':" + string(error_buffer));
    }
    
    // compiles packet filter to packet filter structure
    if(pcap_compile(sniffer, &packet_filter, filter, 0, mask) < 0){
        exit_error("Unable to parse filter '" + string(filter) + "': " + string(pcap_geterr(sniffer)));
    }

    // applies packet filter to sniffer
    if(pcap_setfilter(sniffer, &packet_filter) < 0){
        exit_error("Unable to apply filter '" + string(filter) + "': " + string(pcap_geterr(sniffer)));
    }

    /**
     * @brief sniffs packets
     * @param int number_of_packets Number of packets to be sniffed specified by -n argument
     * @param function handle_packets Callback to packet handling function
     * @param NULL Unused user information
    */
    pcap_loop(sniffer, number_of_packets, handle_packets, NULL);
    
    // close sniffing session
    pcap_close(sniffer);
    
    return 0;
}