/* ------------------------------------------------------------------------
    CS-455  Advanced Computer Networking
    Simplified Packet Analysis Programming Projects
    Designed By:        Dr. Mohamed Aboutabl  (c) 2026
    
    Implemented By:     The Blake Buchert
    File Name:          p1.c

---------------------------------------------------------------------------*/

#include "mypcap.h"

/*-------------------------------------------------------------------------*/
void usage(char *cmd)
{
    printf("Usage: %s PCAP_file_Name\n" , cmd);
}

/*-------------------------------------------------------------------------*/

int main( int argc  , char *argv[] )
{
    char        *pcapIn ;
    pcap_hdr_t   pcapHdr ;
    packetHdr_t  pktHdr  ;
    uint8_t      ethFrame[MAXFRAMESZ] ;
    etherHdr_t  *frameHdrPtr = (etherHdr_t  *) ethFrame ;
    int          pktNum = 0 ;
    
    if ( argc < 2 )
    {
        usage( argv[0] ) ;
        exit ( EXIT_FAILURE ) ;
    }

    pcapIn = argv[1] ;
    printf("\nProcessing PCAP file '%s'\n\n" , pcapIn ) ;

    /* Read the global header of the pcapInput file */
    if ( readPCAPhdr( pcapIn , &pcapHdr ) != 0 )
        errorExit( "Failed to read global header from the PCAP file " ) ;

    /* Print the global header of the pcap file */
    printPCAPhdr( &pcapHdr ) ;

    /* Print labels before any packets are printed */
    puts("") ;
    printf("%6s %14s %6s / %6s %-20s %-20s %8s %s\n" ,
           "PktNum" , "Time Stamp" , "OrgLen" , "Captrd"  , 
           "Source" , "Destination" , "Protocol" , "info");

    /* Read one packet at a time */
    while ( getNextPacket( &pktHdr , ethFrame ) )
    {
        pktNum++ ;
        printf("%6d ", pktNum ) ;
        printPacketMetaData( &pktHdr ) ;
        printPacket( frameHdrPtr ) ;
        puts("");       
    }
    
    printf("\nReached end of PCAP file '%s'\n" , pcapIn ) ;
    cleanUp() ;    
}

