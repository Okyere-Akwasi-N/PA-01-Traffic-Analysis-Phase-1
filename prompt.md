

## TERMINAL COMMANDS (COPY/PASTE)

```bash
gcc -Wall -o p1 p1.c mypcap.c

./p1 trafficArpIcmp.pcap     > myOut1.txt
./p1 trafficUdpTcp.pcap      > myOut2.txt
./p1 trafficIPoptions.pcap   > myOut3.txt

diff -s myOut1.txt expectedOutput1.txt > diff1.txt
diff -s myOut2.txt expectedOutput2.txt > diff2.txt
diff -s myOut3.txt expectedOutput3.txt > diff3.txt
```