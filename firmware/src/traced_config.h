#ifndef TRACED_CONFIG_H
#define TRACED_CONFIG_H

/* Network of the lab cluster (head node 10.0.0.254, /24). */
#define TRACED_NETMASK  "255.255.255.0"
#define TRACED_GATEWAY  "10.0.0.254"

/* Uncomment to print on the UART (off for measurement runs). */
/* #define TRACED_UART_DEBUG */

/* Port of the measurement service (step 4b). PROVISIONAL: the protocol
 * ports are decided later; 41000 is outside the ports used by the other
 * lab projects. */
#define TRACED_MEASURE_PORT 41000

/* TRACED protocol constants (ports, sizes, timers) are added here as the
 * open points are decided and measured: none is fixed yet. */

#endif
