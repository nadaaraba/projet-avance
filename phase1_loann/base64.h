#ifndef __BASE64__

#define __BASE64__

#include "../phase1_nada/rsa_common_header.h"
#include "../phase1_nada/phase1/phase1.h"
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

unsigned char *base64_decode(const char *data,
                             size_t input_length,
                             size_t *output_length);

char *base64_encode(const unsigned char *data,
                    size_t input_length,
                    size_t *output_length);

/* Codes de retour communs (phase1_adam/chiffrement.h) : RSA_SUCCES, RSA_ERREUR_PARAMETRE,
 * RSA_ERREUR_FICHIER, RSA_ERREUR_MEMOIRE, et RSA_ERREUR_FORMAT si le fichier n'est pas du Base64. */
int file_to_base64(const char *in, const char *out);

int base64_to_file(const char *in, const char *out);

/* Tests du module : 0 si tous passent, 1 sinon (comme tester_chiffrement_adam). */
int test_base64(void);

/* Les tableaux Base64 sont stricts ; les fichiers acceptent les espaces et retours ligne. */
/* Les buffers retournes par encode/decode sont a liberer avec free(). */
void build_decoding_table(void);
void base64_cleanup(void);

#endif
