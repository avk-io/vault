#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sodium.h>

#define VAULT_FILE  "vault.dat"
#define MAX_LINE 128
#define MASTER_PW_MAX 128
#define KEY_LEN crypto_secretbox_KEYBYTES

unsigned char key[KEY_LEN];
char master_password[MASTER_PW_MAX];

typedef struct vault{
    char service[16];
    char username[32];
    char password[64];
} credentials;

typedef struct {
    unsigned int count;
    credentials *entries;
} vault_data;

typedef enum {LOCKED,UNLOCKED} vault_state;

int save_vault(vault_data *vault);
int load_vault(vault_data *vault);
int vault_add(vault_data *vault, credentials entry);

void input(credentials *entry)
{
    printf("Enter the username: ");
    fgets(entry->username, sizeof(entry->username), stdin);
    entry->username[strcspn(entry->username,"\n")] = '\0';
    printf("Enter the password: ");
    fgets(entry->password, sizeof(entry->password), stdin);
    entry->password[strcspn(entry->password,"\n")] = '\0';
}

void get_list_services(vault_data *vault)
{
    if(vault->count == 0){
        printf("No services yet!\n");
        return;
    }

    printf("Available Service:\n");

    for(unsigned int i = 0; i < vault->count; i++){
        printf("> %s\n", vault->entries[i].service);
    }
}

void add_entry(vault_data *vault, const char *service)
{
    credentials entry;

    memset(&entry, 0, sizeof(credentials));

    strncpy(
        entry.service,
        service,
        sizeof(entry.service) - 1
    );

    input(&entry);

    for(unsigned int i = 0; i < vault->count; i++){
        if(strcmp(vault->entries[i].service, service) == 0){
            vault->entries[i] = entry;

            if(save_vault(vault)){
                printf("Record for '%s' updated successfully.\n", service);
            }else{
                printf("Failed to save vault.\n");
            }

            sodium_memzero(&entry, sizeof(entry));
            return;
        }
    }

    if(vault_add(vault, entry)){
        if(save_vault(vault)){
            printf("Record for '%s' added successfully.\n", service);
        }else{
            printf("Failed to save vault.\n");
        }
    }else{
        printf("Failed to allocate memory.\n");
    }

    sodium_memzero(&entry, sizeof(entry));
}

void get_entry(vault_data *vault, const char *service)
{
    for(unsigned int i = 0; i < vault->count; i++){
        if(strcmp(vault->entries[i].service, service) == 0){
            printf("Username: %s\n", vault->entries[i].username);
            printf("Password: %s\n", vault->entries[i].password);
            return;
        }
    }

    printf("No Entry found for %s.\n", service);
}

void delete_entry(vault_data *vault, const char *service)
{
    for(unsigned int i = 0; i < vault->count; i++){
        if(strcmp(vault->entries[i].service, service) == 0){
            sodium_memzero(&vault->entries[i], sizeof(credentials));

            for(unsigned int j = i; j < vault->count - 1; j++){
                vault->entries[j] = vault->entries[j + 1];
            }
            vault->count--;

            if(vault->count > 0){
                credentials *tmp = realloc(
                    vault->entries,
                    vault->count * sizeof(credentials)
                );
                if(tmp != NULL) vault->entries = tmp;
            }else{
                free(vault->entries);
                vault->entries = NULL;
            }

            if(save_vault(vault)){
                printf("Record for '%s' deleted.\n", service);
            }else{
                printf("Failed to save vault.\n");
            }
            return;
        }
    }

    printf("No entry found for %s.\n", service);
}

/* ---------- NEW: change master password ---------- */
int change_master_password(vault_data *vault)
{
    char current[MASTER_PW_MAX];
    char new1[MASTER_PW_MAX];
    char new2[MASTER_PW_MAX];

    printf("Enter current master password: ");
    if (fgets(current, sizeof(current), stdin) == NULL) return 0;
    current[strcspn(current, "\n")] = '\0';

    if (strcmp(current, master_password) != 0) {
        printf("Incorrect current password.\n");
        sodium_memzero(current, sizeof(current));
        return 0;
    }
    sodium_memzero(current, sizeof(current));

    printf("Enter new master password: ");
    if (fgets(new1, sizeof(new1), stdin) == NULL) return 0;
    new1[strcspn(new1, "\n")] = '\0';

    if (strlen(new1) == 0) {
        printf("New password cannot be empty.\n");
        sodium_memzero(new1, sizeof(new1));
        return 0;
    }

    printf("Confirm new master password: ");
    if (fgets(new2, sizeof(new2), stdin) == NULL) {
        sodium_memzero(new1, sizeof(new1));
        return 0;
    }
    new2[strcspn(new2, "\n")] = '\0';

    if (strcmp(new1, new2) != 0) {
        printf("Passwords do not match.\n");
        sodium_memzero(new1, sizeof(new1));
        sodium_memzero(new2, sizeof(new2));
        return 0;
    }
    sodium_memzero(new2, sizeof(new2));

    /* Temporarily switch to the new password */
    char old_master[MASTER_PW_MAX];
    memcpy(old_master, master_password, sizeof(master_password));
    sodium_memzero(master_password, sizeof(master_password));
    strncpy(master_password, new1, sizeof(master_password) - 1);
    master_password[sizeof(master_password) - 1] = '\0';
    sodium_memzero(new1, sizeof(new1));

    /* Re-encrypt everything with the new password */
    if (!save_vault(vault)) {
        /* restore old password on failure */
        memcpy(master_password, old_master, sizeof(master_password));
        sodium_memzero(old_master, sizeof(old_master));
        printf("Failed to save vault with new password.\n");
        return 0;
    }

    sodium_memzero(old_master, sizeof(old_master));
    sodium_memzero(key, sizeof(key));   /* force re-derivation next time */

    printf("Master password changed successfully.\n");
    return 1;
}

void get_help(vault_state state)
{   
    if(state==LOCKED){
        printf("Available commands:\n");
        printf("  unlock\n");
        printf("  exit/quit\n");
    }else{
        printf("Available commands:\n");
        printf("  add <service>\n");
        printf("  get <service>\n");
        printf("  delete <service>\n");
        printf("  list\n");
        printf("  change / passwd   (change master password)\n");
        printf("  lock\n");
        printf("  exit/quit\n");
    }
}

void init_vault(vault_data *vault){
    vault->count = 0;
    vault->entries = NULL;
}

void free_vault(vault_data *vault){
    if(vault->entries != NULL){
        for(unsigned int i = 0; i < vault->count; i++){
            sodium_memzero(&vault->entries[i], sizeof(credentials));
        }
    }
    free(vault->entries);
    vault->entries = NULL;
    vault->count = 0;
}

int vault_add(vault_data *vault,credentials entry)
{
    credentials *tmp = realloc(
        vault->entries,
        (vault->count + 1)*sizeof(credentials)
    );
    if(tmp==NULL) return 0;

    vault->entries = tmp;
    vault->entries[vault->count] = entry;
    vault->count++;

    return 1;
}

int save_vault(vault_data *vault)
{
    size_t plaintext_len =
        sizeof(vault->count) +
        vault->count * sizeof(credentials);

    unsigned char *plaintext = malloc(plaintext_len);

    if(plaintext == NULL){
        return 0;
    }

    memcpy(plaintext, &vault->count, sizeof(vault->count));

    if(vault->count > 0){
        memcpy(
            plaintext + sizeof(vault->count),
            vault->entries,
            vault->count * sizeof(credentials)
        );
    }

    unsigned char salt[crypto_pwhash_SALTBYTES];
    unsigned char nonce[crypto_secretbox_NONCEBYTES];

    unsigned char *ciphertext =
        malloc(plaintext_len + crypto_secretbox_MACBYTES);

    if(ciphertext == NULL){
        sodium_memzero(plaintext, plaintext_len);
        free(plaintext);
        return 0;
    }

    randombytes_buf(salt, sizeof(salt));
    randombytes_buf(nonce, sizeof(nonce));

    if(crypto_pwhash(
        key,
        sizeof(key),
        master_password,
        strlen(master_password),
        salt,
        crypto_pwhash_OPSLIMIT_INTERACTIVE,
        crypto_pwhash_MEMLIMIT_INTERACTIVE,
        crypto_pwhash_ALG_DEFAULT
    )!=0){
        sodium_memzero(plaintext, plaintext_len);
        free(plaintext);
        free(ciphertext);
        return 0;
    }

    if(crypto_secretbox_easy(
        ciphertext,
        plaintext,
        plaintext_len,
        nonce,
        key
    ) != 0){
        sodium_memzero(plaintext, plaintext_len);
        free(plaintext);
        free(ciphertext);
        return 0;
    }

    FILE *fp = fopen(VAULT_FILE, "wb");

    if(fp == NULL){
        sodium_memzero(plaintext, plaintext_len);
        free(plaintext);
        free(ciphertext);
        return 0;
    }

    fwrite(salt, sizeof(salt), 1, fp);
    fwrite(nonce, sizeof(nonce), 1, fp);
    fwrite(
        ciphertext,
        plaintext_len + crypto_secretbox_MACBYTES,
        1,
        fp
    );

    fclose(fp);

    /* restrict vault file to the owner only */
    chmod(VAULT_FILE, S_IRUSR | S_IWUSR);

    sodium_memzero(plaintext, plaintext_len);
    free(plaintext);
    free(ciphertext);

    return 1;
}

int load_vault(vault_data *vault)
{
    FILE *fp = fopen(VAULT_FILE, "rb");

    if(fp == NULL){
        return 1; // No vault yet
    }

    unsigned char salt[crypto_pwhash_SALTBYTES];
    unsigned char nonce[crypto_secretbox_NONCEBYTES];

    if(fread(salt, sizeof(salt), 1, fp) != 1 ||
       fread(nonce, sizeof(nonce), 1, fp) != 1){
        fclose(fp);
        return 0;
    }

    fseek(fp, 0, SEEK_END);
    long file_size = ftell(fp);

    long ciphertext_len =
        file_size -
        sizeof(salt) -
        sizeof(nonce);

    if(ciphertext_len <= crypto_secretbox_MACBYTES){
        fclose(fp);
        return 0;
    }

    fseek(
        fp,
        sizeof(salt) + sizeof(nonce),
        SEEK_SET
    );

    unsigned char *ciphertext = malloc(ciphertext_len);

    if(ciphertext == NULL){
        fclose(fp);
        return 0;
    }

    if(fread(ciphertext, ciphertext_len, 1, fp) != 1){
        free(ciphertext);
        fclose(fp);
        return 0;
    }

    fclose(fp);

    if(crypto_pwhash(
        key,
        sizeof(key),
        master_password,
        strlen(master_password),
        salt,
        crypto_pwhash_OPSLIMIT_INTERACTIVE,
        crypto_pwhash_MEMLIMIT_INTERACTIVE,
        crypto_pwhash_ALG_DEFAULT
    )!=0){
        free(ciphertext);
        return 0;
    }

    unsigned long long plaintext_len =
        ciphertext_len - crypto_secretbox_MACBYTES;

    unsigned char *plaintext = malloc(plaintext_len);

    if(plaintext == NULL){
        free(ciphertext);
        return 0;
    }

    if(crypto_secretbox_open_easy(
        plaintext,
        ciphertext,
        ciphertext_len,
        nonce,
        key
    ) != 0){
        /* wrong master password, or corrupted/tampered file */
        free(ciphertext);
        free(plaintext);
        return 0;
    }

    unsigned int count;

    memcpy(
        &count,
        plaintext,
        sizeof(count)
    );

    credentials *new_entries = NULL;

    if(count > 0){
        new_entries = malloc(
            count * sizeof(credentials)
        );

        if(new_entries == NULL){
            sodium_memzero(plaintext, plaintext_len);
            free(ciphertext);
            free(plaintext);
            return 0;
        }

        memcpy(
            new_entries,
            plaintext + sizeof(count),
            count * sizeof(credentials)
        );
    }

    /* only replace vault contents once decryption has fully succeeded */
    free(vault->entries);
    vault->entries = new_entries;
    vault->count = count;

    sodium_memzero(plaintext, plaintext_len);
    free(ciphertext);
    free(plaintext);

    return 1;
}

int main(void) {
    if(sodium_init() < 0){
        fprintf(stderr, "Failed to initialize libsodium.\n");
        return 1;
    }

    vault_state state = LOCKED;
    char line[MAX_LINE];

    vault_data vault;
    init_vault(&vault);

    printf("Welcome to secure vault. Type 'help' for commands.\n");

    while(1){
        printf("%s> ",state==LOCKED ? "locked": "vault");
        
        if(fgets(line,sizeof(line),stdin)==NULL){
            break;
        }

        line[strcspn(line,"\n")] = '\0';

        
        const char *command = strtok(line," ");
        const char *service = strtok(NULL," ");


        if(command == NULL){
            continue;
        }

        if((strcmp(command,"add")==0 || strcmp(command,"get")==0 ||
            strcmp(command,"delete")==0) && service == NULL){
            printf("Usage: %s <service>\n", command);
            continue;
        }

        if(strcmp(command,"exit")==0 || strcmp(command,"quit")==0){
            break;
        } else if(strcmp(command,"help")==0){
            get_help(state);
        } else if(strcmp(command,"unlock")==0){
            char password[MASTER_PW_MAX];
            printf("Enter master password: ");
            fgets(password,sizeof(password),stdin);
            password[strcspn(password,"\n")] = '\0';

            strncpy(master_password, password, sizeof(master_password) - 1);
            master_password[sizeof(master_password) - 1] = '\0';
            sodium_memzero(password, sizeof(password));

            FILE *probe = fopen(VAULT_FILE, "rb");
            if(probe != NULL){
                fclose(probe);

                /* existing vault: the password is only "correct" if it decrypts it */
                if(load_vault(&vault)){
                    state = UNLOCKED;
                    printf("Vault Unlocked.\n");
                }else{
                    printf("Incorrect password.\n");
                    sodium_memzero(master_password, sizeof(master_password));
                }
            }else{
                /* first run: whatever is entered here becomes the master password */
                state = UNLOCKED;
                printf("No existing vault found. This password is now your master password.\n");
            }
        } else if(state == UNLOCKED){
            if (strcmp(command, "add") == 0) {
                add_entry(&vault,service);
            } else if (strcmp(command, "get") == 0) {
                get_entry(&vault,service);
            } else if (strcmp(command, "delete") == 0) {
                delete_entry(&vault,service);
            } else if (strcmp(command, "change") == 0 || strcmp(command, "passwd") == 0) {
                change_master_password(&vault);
            } else if(strcmp(command,"lock")==0){
                free_vault(&vault);
                init_vault(&vault);
                sodium_memzero(master_password, sizeof(master_password));
                sodium_memzero(key, sizeof(key));
                state = LOCKED;
                printf("Vault Locked.\n");
            }else if(strcmp(command,"list")==0){
                get_list_services(&vault);
            }else {
                printf("Unknown command: %s\n", command);
                continue;
            }
        }else{
            printf("Vault is locked , Type 'unlock' to unlock the vault.\n");
        }

    }
    free_vault(&vault);
    sodium_memzero(master_password, sizeof(master_password));
    sodium_memzero(key, sizeof(key));
    return 0;
}