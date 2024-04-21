CC	 	= g++
CFLAGS	= -c -Wall -Wextra -std=c++11

OBJS	= ipk-sniffer.o
SOURCE	= ipk-sniffer.cpp
TARGET	= ipk-sniffer
LIBS 	= -lpcap

all: $(OBJS)
	$(CC) $(OBJS) -o $(TARGET) $(LIBS);
	rm -f $(OBJS)

$(OBJS): $(SOURCE)
	$(CC) $(CFLAGS) $(SOURCE)

clean:
	rm -f $(OBJS) $(TARGET)