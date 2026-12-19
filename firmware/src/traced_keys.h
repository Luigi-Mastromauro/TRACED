#ifndef TRACED_KEYS_H
#define TRACED_KEYS_H
#include <stdint.h>
#include <stddef.h>

/* Keys of this node (spec sec. 4.2), loaded via JTAG by deploy.tcl into a
 * memory region the program never uses (KEY_ADDR, see lscript.ld and
 * pc/keys.py for the layout). Read once at boot by keys_init(). */
#define KEY_ADDR     0x1FF00000u
#define KEY_BLOB_MAX 4096u
#define KEYS_MAX_OWN 2       /* 2 only for the board that asks a second ID */
#define KEYS_MAX_PUB 32

enum { KEYS_OK = 0, KEYS_NO_BLOB = 1, KEYS_BAD_FORMAT = 2, KEYS_BAD_HASH = 3,
       KEYS_OWN_NOT_IN_TABLE = 4, KEYS_OWN_MISMATCH = 5,
       KEYS_NOT_MY_ID = 6 };

/* dip = board number from the switches: the first own key must have that id
 * (decision 8c; a second own key is only for the second-ID attacker) */
int      keys_init(uint16_t dip);         /* returns KEYS_* status */
int      keys_status(void);
int      keys_n_own(void);
int      keys_n_pub(void);
uint16_t keys_own_id(int k);
const uint8_t *keys_pub(uint16_t id);     /* NULL if the id has no key */
void     keys_sign(int k, const uint8_t *msg, size_t len, uint8_t sig[64]);
/* keyed pseudo-random function of this node: HMAC-SHA256(own secret seed, in).
 * Unpredictable for anybody without the private key (used for challenge seeds). */
void     keys_prf(int k, const uint8_t *in, size_t len, uint8_t out[32]);
/* 0 = valid, -1 = unknown sender, -2 = bad signature */
int      keys_verify(uint16_t id, const uint8_t *msg, size_t len, const uint8_t sig[64]);
#endif
