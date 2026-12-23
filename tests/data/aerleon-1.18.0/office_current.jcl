firewall {
    family inet {
        /*
         ** $Id:$
         ** $Date:$
         ** $Revision:$
         **
         */
        replace: filter OFFICE {
            interface-specific;
            term allow-staff-acct-https {
                from {
                    source-address {
                        10.10.0.0/24;
                    }
                    destination-address {
                        10.30.0.0/28;
                    }
                    protocol tcp;
                    destination-port 443;
                }
                then accept;
            }
            term deny-guests-internal {
                from {
                    source-address {
                        10.20.0.0/24;
                    }
                    destination-address {
                        10.0.0.0/8;
                    }
                    protocol tcp;
                }
                then {
                    discard;
                }
            }
            term allow-guests-web {
                from {
                    source-address {
                        10.20.0.0/24;
                    }
                    protocol tcp;
                    destination-port [ 80 443 ];
                }
                then accept;
            }
            term allow-staff-dns {
                from {
                    source-address {
                        10.10.0.0/24;
                    }
                    destination-address {
                        10.30.0.2/32;
                    }
                    protocol udp;
                    destination-port 53;
                }
                then accept;
            }
        }
    }
}
