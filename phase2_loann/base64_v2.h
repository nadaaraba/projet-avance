#ifndef BASE64_V2_H
#define BASE64_V2_H

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include "../phase1_nada/rsa_common_header.h"

/* Clef publique : "DIYPG_PUBKEY_V3 <type> <E> <N>" encode en base64, type = "crypt" ou "sign". */
#define PUBKEY_TYPE_TAILLE 6   /* "crypt" + '\0' */

/* Codes de retour communs (phase1_adam/chiffrement.h) : RSA_SUCCES, RSA_ERREUR_PARAMETRE (parametre NULL
 * ou type inconnu) ou RSA_ERREUR_FICHIER (ecriture impossible). */
int export_pubkey_b64(const char *filename, const rsaKey_t *key, const char *type);
/* RSA_SUCCES et remplit key et type ; sinon RSA_ERREUR_FICHIER (illisible) ou RSA_ERREUR_FORMAT (format ou
 * type invalide), sans rien modifier. Les quatre fonctions de fichiers renvoient aussi des codes RSA_*. */
int import_pubkey_b64(const char *filename, rsaKey_t *key, char type[PUBKEY_TYPE_TAILLE]);

int file_to_base64_v2(const char *in_filename, const char *out_filename);
int base64_to_file_v2(const char *in_filename, const char *out_filename);

int chiffrer_fichier_blocs_b64(const char *fichier_in, const char *fichier_out, const rsaKey_t *pubKey);
int dechiffrer_fichier_blocs_b64(const char *fichier_in, const char *fichier_out, const rsaKey_t *privKey);

#endif
