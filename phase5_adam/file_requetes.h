#ifndef FILE_REQUETES_ADAM_H
#define FILE_REQUETES_ADAM_H

#include "../phase4_digest/certification.h"

typedef struct noeud_requete_s noeud_requete_t;
typedef struct {
    noeud_requete_t *tete;
    noeud_requete_t *fin;
} file_requetes_t;

/* Erreurs a partir de -50 : pas de collision avec RSA_*, CMD_*, CONTACTS_* ni BC_*. */
typedef enum {
    FILE_REQUETES_SUCCES = 0,
    FILE_REQUETES_ERREUR_PARAMETRE = -50,
    FILE_REQUETES_ERREUR_MEMOIRE = -51,
    FILE_REQUETES_ERREUR_FICHIER = -52,
    FILE_REQUETES_ERREUR_FORMAT = -53
} file_requetes_resultat_t;

/* Initialiser la file avec {0}. Ajouter copie une demande déjà vérifiée. */
int file_requetes_ajouter(file_requetes_t *file, const certif_demande_t *demande);
/* Le pointeur reste valide jusqu'au retrait de cette demande ou à la libération de la file. */
const certif_demande_t *file_requetes_consulter(const file_requetes_t *file);
bool file_requetes_retirer(file_requetes_t *file);
void file_requetes_liberer(file_requetes_t *file);

/* Remplace la file si toutes les demandes ont pu être lues. Le fichier reste en place.
 * ligne_erreur, si fourni, indique la première ligne mal formée, à partir de 1. */
int file_requetes_charger(file_requetes_t *file, const char *chemin, size_t *ligne_erreur);

#endif
