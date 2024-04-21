/**
 * Author:  Martin Božko
 * Login:   xbozko01
 * Date:    22.04.2024
 * Project: IPK-ZETA : Packet sniffer
*/

using namespace std;

#include <iostream>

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
            "--ndp      - dispaly only NDP packets (subset of ICMPv6).\n"
            "--mld      - display only MLD packets (subset of ICMPv6).\n"
            "--arp      - display only ARP frames.\n"
            "--igmp     - display only IGMP packets.\n"
            "-n <number> - number of packets to display.\n"
            "\n-h | --help to bring up this menu.\n";
    exit(EXIT_SUCCESS);
}

void print_interfaces(){
    printf("%s", "interfaces...\n");
    exit(EXIT_SUCCESS);
}

/**
 * Global variables
*/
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
int number_of_packets = 1;

void parse_arguments(int argc, char **argv){
    //./ipk-sniffer [-i interface | --interface interface] 
    //              {-p|--port-source|--port-destination port 
    //              [--tcp|-t] [--udp|-u]} [--arp] [--ndp] 
    //              [--icmp4] [--icmp6] [--igmp] [--mld] {-n num}
    //              -h --help

    string argument;
    if(argc == 1 || (argc == 2 && (string(argv[1]) == "-i" || string(argv[1]) == "--interface"))){
        print_interfaces();
    }

    // search for help first? is help even part of assignment?

    for(size_t index = 1; index < argc; index++){
        argument = string(argv[index]);

        if(argument == "--help" || argument == "-h"){
            print_help();
        } else if(argument == "--interface" || argument == "-i"){
            // set interface
        } else if(argument == "--tcp" || argument == "-t"){
            // set TCP flag
            tcp_flag = true;
        } else if(argument == "--udp" || argument == "-u"){
            // set UDP flag
            udp_flag = true;
        } else if(argument == "--port" || argument == "-p"){
            // set port flag and port number
            // TODO: have all port parsing in one if, not spliced
            try{
                port_number = stoi(argv[index + 1]);
                port_flag = true;
                index++;
                printf("port number: %i\n", port_number);
            } catch(exception){
                printf("Invalid --port parameter, could not convert %s to integer.\n", argv[index + 1]);
                exit(EXIT_FAILURE);
            }
        } else if(argument == "--port-destination"){
            // set port destination number
            try{
                destination_port_number = stoi(argv[index + 1]);
                destination_flag = true;
                index++;
            } catch(exception){
                printf("Invalid --port-destination parameter, could not convert %s to integer.\n", argv[index + 1]);
                exit(EXIT_FAILURE);
            }
        } else if(argument == "--port-source"){
            // set port source number
            try{
                source_port_number = stoi(argv[index + 1]);
                source_flag = true;
                index++;
            } catch(exception){
                printf("Invalid --port-source parameter, could not convert %s to integer.\n", argv[index + 1]);
                exit(EXIT_FAILURE);
            }
        } else if(argument == "--icmp4"){
            // set ICMPv4 flag
        } else if(argument == "--icmp6"){
            // set ICMPv6 flag
        } else if(argument == "--ndp"){
            // set NDP flag
        } else if(argument == "--mld"){
            // set MLD flag
        } else if(argument == "--arp"){
            // set ARP flag
        } else if(argument == "--igmp"){
            // set IGMP flag
        } else if(argument == "-n"){
            // set number of packets
        } else {
            printf("index %li, %s\n", index, argument);
            exit(EXIT_FAILURE);
        }
    }
}

void evaluate_argument_conflicts(){

}

int main(int argc, char **argv){
    parse_arguments(argc, argv);
    return 0;
}