#ifndef TRACED_PARAMS_H
#define TRACED_PARAMS_H
/* TRACED PARAMS / START handling and the LOG line (decisions 8e, 8f, 8j, 8l).
 * Payload layout: see pc/params.py. Key ids: traced_params_keys.h (generated). */
#include <stdint.h>
#include "traced_msg.h"
#include "traced_params_keys.h"

#define TP_MAX_NODES 32
enum { TP_NONE = 0, TP_OK = 1, TP_BAD_FORMAT = 2, TP_NOT_LISTED = 3, TP_WRONG_EPOCH = 4 };
enum { TP_FLAG_PROTOCOL = 1, TP_FLAG_LATE = 2, TP_FLAG_SPARE = 4 };

typedef struct {
	uint16_t id; uint32_t ip; uint8_t mac[6]; uint8_t cls, flags; uint16_t epoch; uint8_t attack; uint32_t attack_param;
} tp_node;

extern uint32_t P[PK_COUNT];          /* parameter values (fractions x1000) */

/* called by the receive path for every ACCEPTED message (parser passed) */
void tparams_on_msg(const tmsg *m);
int  tparams_status(void);
int  tparams_started(void);
const uint8_t *tparams_hash(void);    /* SHA-256 of the PARAMS payload */
int  tparams_n_nodes(void);
const tp_node *tparams_node(int i);
int  tparams_own_class(void);
int  tparams_static_arp(void);
uint32_t tparams_rejected(void);
uint32_t tparams_run_id(void);
/* send one signed LOG line to the PC (dest 0, port log_port); returns 0 or -1 */
int  tparams_log_send(uint32_t round, uint8_t role);
/* same, with `ext` (starting with n_entries u8) appended in place of the empty row list */
int  tparams_log_send_ext(uint32_t round, uint8_t role, const uint8_t *ext, uint16_t ext_len);
uint64_t tparams_seed(void);
int  tparams_own_flags(void);
int  tparams_own_attack(uint32_t *param);   /* attack code from PARAMS (0 = honest) */

#endif
