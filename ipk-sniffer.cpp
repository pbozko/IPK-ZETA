/**
 * Author:  Martin Božko
 * Login:   xbozko01
 * Date:    22.04.2024
 * Project: IPK-ZETA : Packet sniffer
*/

using namespace std;

#include <iostream>
#include <string>
#include <pcap.h>

bool is_numeric(const std::string& str){
    for(char c : str){
        if(!isdigit(c)){
            return false;
        }
    }
    return true;
}

int convert_to_int(const std::string& str){
    if(!is_numeric(str)){
        throw invalid_argument("Non-numeric character found in parameter.\n");
    }

    return stoi(str);
}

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
    //              [-h|--help]

    if(argc == 1 || (argc == 2 && (string(argv[1]) == "-i" || string(argv[1]) == "--interface"))){
        print_interfaces();
    }

    // search for help first? is help even part of assignment?

    string argument, parameter;
    for(int index = 1; index < argc; index++){
        argument = string(argv[index]);
        // TODO: parameter out of range

        if(argument == "--help" || argument == "-h"){
            print_help();

        } else if(argument == "--interface" || argument == "-i"){
            // set interface
            // TODO: validate interface
            try{
                parameter = string(argv[index + 1]);
                interface = parameter;
            }catch(const exception &e){
                cout << argument << " is missing parameter.\n";
                exit(EXIT_FAILURE);
            }            

        } else if(argument == "--tcp" || argument == "-t"){
            // set TCP flag
            tcp_flag = true;

        } else if(argument == "--udp" || argument == "-u"){
            // set UDP flag
            udp_flag = true;

        } else if(argument == "--port" || argument == "-p"){
            // set port flag and port number
            try{
                try{
                    parameter = string(argv[index + 1]);
                } catch(const exception &e){
                    cout << "'" << argument << "' is missing parameter.\n";
                    exit(EXIT_FAILURE);
                }
                port_number = convert_to_int(parameter);
                port_flag = true;
                index++;
            } catch(const exception &e){
                cout << "Invalid '" << argument << "' parameter, could not convert '" << parameter << "' to integer.\n";
                exit(EXIT_FAILURE);
            }
        } else if(argument == "--port-destination"){
            // set port destination flag and  number
            try{
                try{
                    parameter = string(argv[index + 1]);
                } catch(const exception &e){
                    cout << "'" << argument << "' is missing parameter.\n";
                    exit(EXIT_FAILURE);
                }
                destination_port_number = convert_to_int(parameter);
                destination_flag = true;
                index++;
            } catch(const exception &e){
                cout << "Invalid '" << argument << "' parameter, could not convert '" << parameter << "' to integer.\n";
                exit(EXIT_FAILURE);
            }
        } else if(argument == "--port-source"){
            // set port source flag and number
            try{
                try{
                    parameter = string(argv[index + 1]);
                } catch(const exception &e){
                    cout << "'" << argument << "' is missing parameter.\n";
                    exit(EXIT_FAILURE);
                }
                source_port_number = convert_to_int(parameter);
                source_flag = true;
                index++;
            } catch(const exception &e){
                cout << "Invalid '" << argument << "' parameter, could not convert '" << parameter << "' to integer.\n";
                exit(EXIT_FAILURE);
            }
        } else if(argument == "--icmp4"){
            // set ICMPv4 flag
            icmp4_flag = true;

        } else if(argument == "--icmp6"){
            // set ICMPv6 flag
            icmp6_flag = true;

        } else if(argument == "--ndp"){
            // set NDP flag
            ndp_flag = true;

        } else if(argument == "--mld"){
            // set MLD flag
            mld_flag = true;

        } else if(argument == "--arp"){
            // set ARP flag
            arp_flag = true;

        } else if(argument == "--igmp"){
            // set IGMP flag
            igmp_flag = true;

        } else if(argument == "-n"){
            // set number of packets
            try{
                parameter = string(argv[index + 1]);
                number_of_packets = convert_to_int(parameter);
                index++;
            }catch(const exception &e){
                // TODO: this message as a custom exception, code repeats too much?
                cout << "Invalid " << argument << " parameter, could not convert " << parameter << " to integer.\n";
                exit(EXIT_FAILURE);
            }
        } else {
            cout << "Invalid argument at index: " << index << " (" << argument << ")\n";
            exit(EXIT_FAILURE);
        }
    }
}

void evaluate_argument_conflicts(){
    if((port_flag || destination_flag || source_flag) && !tcp_flag && !udp_flag){
        cout << "Port parameter set but no protocol specified.\n";
        exit(EXIT_FAILURE);
    }
    // TODO: find out if this is accurate, probably isnt
    if(destination_flag && source_flag && port_flag){
        cout << "Redundant port number when source and destination already specified.\n";
        exit(EXIT_FAILURE);
    }

    // TODO: check port number in range
    // TODO: check number of packets in range
}

int main(int argc, char **argv){
    parse_arguments(argc, argv);
    return 0;
}