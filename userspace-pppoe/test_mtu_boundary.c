/* Exact regression: Ethernet MTU 1500 = PPPoE header 6 + PPP protocol 2 + IP 1492. */
#include "pppoe_proto.h"
#include <stdio.h>
#include <string.h>
int main(void) {
    struct pppoe_engine e;
    struct ppp_buf out;
    struct wire_buf wire;
    const uint8_t local[6]={2,0,0,0,0,1}, ac[6]={2,0,0,0,0,2};
    uint8_t ppp[1495]={0,0x21}, frame[1518]={0};
    int failures=0;
    engine_init(&e,local,"",0);e.disc=DISC_UP;e.session_id=1;memcpy(e.ac_mac,ac,6);
    for (size_t len=1492;len<=1494;len++) {
        memcpy(frame,local,6);memcpy(frame+6,ac,6);wr16(frame+12,ET_PPPOE_SESS);
        frame[14]=PPPOE_VER_TYPE;wr16(frame+16,1);wr16(frame+18,(uint16_t)len);memcpy(frame+20,ppp,len);
        engine_input(&e,frame,20+len,1);
        if (!engine_pop_ppp(&e,&out) || out.len!=len) {printf("FAIL inbound PPP %zu bytes\n",len);failures++;}
        if (engine_ppp_from_pppd(&e,ppp,len,1)!=0 || !engine_pop_wire(&e,&wire) || wire.len!=20+len) {printf("FAIL outbound PPP %zu bytes\n",len);failures++;}
    }
    if (engine_ppp_from_pppd(&e,ppp,sizeof(ppp),1)==0) {puts("FAIL accepted oversize");failures++;}
    printf("MTU boundary regression: %s\n",failures?"FAIL":"PASS");return failures?1:0;
}
