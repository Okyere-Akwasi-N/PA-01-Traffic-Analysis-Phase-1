/* ------------------------------------------------------------------------
    CS-455  Advanced Computer Networking
    Simplified Packet Analysis Programming Projects
    Designed By:        Dr. Mohamed Aboutabl  (c) 2026
    
    Implemented By:     The Blake Buchert
    File Name:          mypcap.c

---------------------------------------------------------------------------*/

#include "mypcap.h"

/*-----------------   GLOBAL   VARIABLES   --------------------------------*/
FILE       *pcapInput  =  NULL ;        /* The input PCAP file            */
bool        bytesOK ;                   /* Does capturer's byte ordering
                                           match mine?                    */
bool        microSec ;                  /* true: ts in usec, false: nsec  */

double      baseTime ;                  /* capture time (seconds) of very
                                           first packet in this file      */
bool        baseTimeSet = false ;


/* ***************************** */
/*          PROJECT 1            */
/* ***************************** */

/*-------------------------------------------------------------------------*/
void errorExit( char *str )
{
    if (str) puts(str) ;
    if ( pcapInput  )  fclose ( pcapInput  ) ;
    exit( EXIT_FAILURE );
}

/*-------------------------------------------------------------------------*/
void cleanUp( )
{
    if ( pcapInput  )  fclose ( pcapInput  ) ;
}


/*-------------------------------------------------------------------------*/
/* Portable byte swap helpers (for PCAP headers when magic is swapped)     */

static uint16_t swap16(uint16_t x) {
    return (uint16_t)((x >> 8) | (x << 8));
}

static uint32_t swap32(uint32_t x) {
    return ((x >> 24) & 0xFF)        |
           ((x >> 8)  & 0xFF00)      |
           ((x << 8)  & 0xFF0000)    |
           ((x << 24) & 0xFF000000);
}

static void swapPcapHdr(pcap_hdr_t *p)
{
    p->version_major = swap16(p->version_major);
    p->version_minor = swap16(p->version_minor);
    p->thiszone      = (int32_t)swap32((uint32_t)p->thiszone);
    p->sigfigs       = swap32(p->sigfigs);
    p->snaplen       = swap32(p->snaplen);
    p->network       = swap32(p->network);
}

static void swapPacketHdr(packetHdr_t *p)
{
    p->ts_sec   = swap32(p->ts_sec);
    p->ts_usec  = swap32(p->ts_usec);
    p->incl_len = swap32(p->incl_len);
    p->orig_len = swap32(p->orig_len);
}


/*-------------------------------------------------------------------------*/
/*  Open the input PCAP file 'fname' and read its global header into 'p'.
    Side effects:
        - Set global FILE *pcapInput
        - Properly set global flags: bytesOK and microSec
        - If necessary, reorder bytes of the global header (except magic)  */

int readPCAPhdr( char *fname , pcap_hdr_t *p)
{
    if (!fname || !p) return -1;

    pcapInput = fopen(fname, "rb");
    if (!pcapInput) return -1;

    if (fread(p, sizeof(pcap_hdr_t), 1, pcapInput) != 1) {
        fclose(pcapInput);
        pcapInput = NULL;
        return -1;
    }

    /* Determine byte ordering and time resolution from magic number */
    switch (p->magic_number) {
        case 0xA1B2C3D4:  /* native byte order, microseconds */
            bytesOK  = true;
            microSec = true;
            break;

        case 0xD4C3B2A1:  /* swapped byte order, microseconds */
            bytesOK  = false;
            microSec = true;
            swapPcapHdr(p);
            break;

        case 0xA1B23C4D:  /* native byte order, nanoseconds */
            bytesOK  = true;
            microSec = false;
            break;

        case 0x4D3CB2A1:  /* swapped byte order, nanoseconds */
            bytesOK  = false;
            microSec = false;
            swapPcapHdr(p);
            break;

        default:
            fclose(pcapInput);
            pcapInput = NULL;
            return -1;
    }

    return 0;
}


/*-------------------------------------------------------------------------*/
/* Print the global header of the PCAP file from buffer 'p'                */

void printPCAPhdr( const pcap_hdr_t *p ) 
{
    printf("magic number %X\n"                           , p->magic_number );    
    printf("major version %u\n"                          , p->version_major );
    printf("minor version %u\n"                          , p->version_minor );
    printf("GMT to local correction %d seconds\n"        , (int)p->thiszone );
    printf("accuracy of timestamps %u\n"                 , p->sigfigs );
    printf("Cut-off max length of captured packets %u\n" , p->snaplen );
    printf("data link type %u\n"                         , p->network );
}


/*-------------------------------------------------------------------------*/
/* Read the next packet header and Ethernet frame into caller buffers.     */

bool getNextPacket( packetHdr_t *p , uint8_t  ethFrame[]  )
{
    if (!p || !ethFrame || !pcapInput) return false;

    if (fread(p, sizeof(packetHdr_t), 1, pcapInput) != 1)
        return false;

    if (!bytesOK)
        swapPacketHdr(p);

    if (p->incl_len == 0 || p->incl_len > MAXFRAMESZ)
        return false;

    if (fread(ethFrame, 1, p->incl_len, pcapInput) != p->incl_len)
        return false;

    /* Compute packet time in seconds */
    double packetTime;
    if (microSec)
        packetTime = (double)p->ts_sec + (double)p->ts_usec / 1000000.0;
    else
        packetTime = (double)p->ts_sec + (double)p->ts_usec / 1000000000.0;

    if (!baseTimeSet) {
        baseTime    = packetTime;
        baseTimeSet = true;
    }

    return true ;
}


/*-------------------------------------------------------------------------*/
/* Print packet capture time (relative to base time) and lengths           */

void printPacketMetaData( const packetHdr_t *p  )
{
    double packetTime;
    if (microSec)
        packetTime = (double)p->ts_sec + (double)p->ts_usec / 1000000.0;
    else
        packetTime = (double)p->ts_sec + (double)p->ts_usec / 1000000000.0;

    double relativeTime = packetTime - baseTime;
    printf("%14.6f %6u / %6u ", relativeTime, p->orig_len, p->incl_len);
}


/*-------------------------------------------------------------------------*/
/* Print the packet's captured data starting with its Ethernet header and  */
/* moving up the protocol hierarchy.                                      */

void printPacket( const etherHdr_t *frPtr )
{
    if (!frPtr) return;

    uint16_t ethType = ntohs(frPtr->eth_type);

    /* ARP packets: show MAC addresses as source/destination, then ARP info */
    if (ethType == PROTO_ARP)
    {
        char srcBuf[MAXMACADDRLEN], dstBuf[MAXMACADDRLEN];
        macToStr(frPtr->eth_srcMAC, srcBuf);
        macToStr(frPtr->eth_dstMAC, dstBuf);

        printf("%-20s %-20s ", srcBuf, dstBuf);

        const arpMsg_t *arp = (const arpMsg_t *)(((const uint8_t *)frPtr) + sizeof(etherHdr_t));
        printARPinfo(arp);
    }
    /* IPv4 packets: show IP addresses as source/destination, then L3/L4 info */
    else if (ethType == PROTO_IPv4)
    {
        const ipv4Hdr_t *ip = (const ipv4Hdr_t *)(((const uint8_t *)frPtr) + sizeof(etherHdr_t));
        printIPinfo(ip);
    }
    /* Anything else: just show MAC addresses and a generic protocol tag */
    else
    {
        char srcBuf[MAXMACADDRLEN], dstBuf[MAXMACADDRLEN];
        macToStr(frPtr->eth_srcMAC, srcBuf);
        macToStr(frPtr->eth_dstMAC, dstBuf);
        printf("%-20s %-20s %-8s -", srcBuf, dstBuf, "OTHER");
    }
}


/*-------------------------------------------------------------------------*/
/*               Suggested Utility Functions                               */
/*-------------------------------------------------------------------------*/


/*-------------------------------------------------------------------------*/
/* Convert a MAC address to xx:xx:xx:xx:xx:xx in caller buffer.            */

char *macToStr( const uint8_t *p , char *buf )
{
    if (!p || !buf) return buf;
    sprintf(buf, "%02x:%02x:%02x:%02x:%02x:%02x",
            p[0], p[1], p[2], p[3], p[4], p[5]);
    return buf;
}


/*-------------------------------------------------------------------------*/
/* Convert an IPv4 address to dotted-decimal string in caller buffer.      */

char *ipToStr( const IPv4addr ip , char *ipStr )
{
    if (!ipStr)
        return ipStr;

    sprintf(ipStr, "%u.%u.%u.%u",
            (unsigned)ip.byte[0],
            (unsigned)ip.byte[1],
            (unsigned)ip.byte[2],
            (unsigned)ip.byte[3]);
    return ipStr;
}


/*-------------------------------------------------------------------------*/
/* Print detailed ARP information: protocol column + human-readable text.  */

void printARPinfo( const arpMsg_t *arp )
{
    if (!arp)
        return;

    char spaStr[MAXIPv4ADDRLEN];
    char tpaStr[MAXIPv4ADDRLEN];
    char shaStr[MAXMACADDRLEN];

    uint16_t oper = ntohs(arp->arp_oper);

    ipToStr(arp->arp_spa, spaStr);
    ipToStr(arp->arp_tpa, tpaStr);
    macToStr(arp->arp_sha, shaStr);

    if (oper == ARPREQUEST)
    {
        /* ARP request: Who has <tpa> ? Tell <spa> */
        printf("%-8s Who has %s ? Tell %s", "ARP", tpaStr, spaStr);
    }
    else if (oper == ARPREPLY)
    {
        /* ARP reply: <spa> is at <sha> */
        printf("%-8s %s is at %s", "ARP", spaStr, shaStr);
    }
    else
    {
        printf("%-8s ARP op %u", "ARP", (unsigned)oper);
    }
}


/*-------------------------------------------------------------------------*/
/* Print IPv4-layer and upper-layer info. For ICMP, delegate details to    */
/* printICMPinfo(); for UDP/TCP, compute AppData length from headers.      */

void printIPinfo( const ipv4Hdr_t *ip )
{
    if (!ip)
        return;

    char srcIP[MAXIPv4ADDRLEN];
    char dstIP[MAXIPv4ADDRLEN];

    ipToStr(ip->ip_srcIP, srcIP);
    ipToStr(ip->ip_dstIP, dstIP);

    /* Source and Destination columns (as IP addresses for IPv4 packets) */
    printf("%-20s %-20s ", srcIP, dstIP);

    /* Header length in bytes and options length */
    uint8_t ihl = ip->ip_verHlen & 0x0F;           /* number of 32-bit words */
    unsigned ipHdrLen = (unsigned)ihl * 4;
    if (ipHdrLen < 20)
        ipHdrLen = 20;                             /* defensive */

    unsigned optionsLen = (ipHdrLen > 20) ? (ipHdrLen - 20) : 0;

    /* Protocol name */
    char protoName[MAXPROTONAMELEN];
    switch (ip->ip_proto)
    {
        case PROTO_ICMP: strcpy(protoName, "ICMP"); break;
        case PROTO_TCP:  strcpy(protoName, "TCP");  break;
        case PROTO_UDP:  strcpy(protoName, "UDP");  break;
        default:         strcpy(protoName, "OTHER");break;
    }

    printf("%-8s IP_HDR{ Len=%u incl. %u options bytes}", protoName,
           ipHdrLen, optionsLen);

    /* Total IP length is stored in network byte order */
    uint16_t totalLen = ntohs(ip->ip_totLen);
    unsigned appDataLen = 0;

    if (totalLen > ipHdrLen && ip->ip_proto == PROTO_ICMP)
    {
        const uint8_t *l4 = ((const uint8_t *)ip) + ipHdrLen;
        const icmpHdr_t *icmp = (const icmpHdr_t *)l4;

        /* Print ICMP-specific header fields */
        printICMPinfo(icmp);

        if (totalLen >= ipHdrLen + sizeof(icmpHdr_t))
            appDataLen = totalLen - ipHdrLen - (unsigned)sizeof(icmpHdr_t);
    }

    printf(" AppData=%5u", appDataLen);
}


/*-------------------------------------------------------------------------*/
/* Print ICMP header fields for Echo Request/Reply. Returns 0; the caller  */
/* computes AppData length independently.                                  */

unsigned printICMPinfo( const icmpHdr_t *icmp )
{
    if (!icmp)
        return 0;

    uint8_t type = icmp->icmp_type;
    uint8_t code = icmp->icmp_code;

    /* Identifier and sequence number live in icmp_line2 (network order) */
    uint16_t id  = (uint16_t)((icmp->icmp_line2[0] << 8) | icmp->icmp_line2[1]);
    uint16_t seq = (uint16_t)((icmp->icmp_line2[2] << 8) | icmp->icmp_line2[3]);

    const char *kind;
    if (type == ICMP_ECHO_REQUEST && code == 0)
        kind = "Echo Request ";
    else if (type == ICMP_ECHO_REPLY && code == 0)
        kind = "Echo Reply   ";
    else
        kind = "ICMP msg    ";

    printf(" ICMP_HDR{ %s:id=%5u, seq=%5u}", kind,
           (unsigned)id, (unsigned)seq);

    return 0;
}

