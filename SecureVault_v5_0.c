/*
 * SecureVault v5.0 - Module 5: typedef and Basic Structures
 * Replaces the parallel 2D arrays from Module 4 with an array of Credential
 * structures while retaining full CRUD operations.
 */

#include <stdio.h>
#include <string.h>

#define VERSION "SecureVault v5.0"
#define MAX_LOGIN_ATTEMPTS 3
#define MASTER_PASSWORD "Vault@123"
#define MAX_CREDENTIALS 20
#define MAX_NAME_LENGTH 30
#define MAX_USERNAME_LENGTH 30
#define MAX_PASSWORD_LENGTH 30
#define MIN_PASSWORD_LENGTH 6
#define STRONG_PASSWORD_SCORE 70
#define MEDIUM_PASSWORD_SCORE 40

typedef char StringName[MAX_NAME_LENGTH];
typedef char StringUsername[MAX_USERNAME_LENGTH];
typedef char StringPassword[MAX_PASSWORD_LENGTH];

typedef struct {
    StringName accountName;
    StringUsername username;
    StringPassword password;
    int strengthScore;
} Credential;

void clearInputBuffer(void);
int readIntInRange(int minVal, int maxVal);
int authenticateUser(void);
int calculatePasswordStrength(const char password[]);
int addCredential(Credential vault[], int count);
void viewCredentials(const Credential vault[], int count);
void updateCredential(Credential vault[], int count);
int deleteCredential(Credential vault[], int count);

void clearInputBuffer(void) {
    int ch = 0;
    while ((ch = getchar()) != '\n' && ch != EOF) { }
}

int readIntInRange(int minVal, int maxVal) {
    int value = 0;
    int valid = 0;

    do {
        if (scanf("%d", &value) != 1) {
            clearInputBuffer();
            printf("Invalid input! Enter an integer (%d-%d): ", minVal, maxVal);
        } else if (value < minVal || value > maxVal) {
            printf("Out of range! Enter an integer (%d-%d): ", minVal, maxVal);
        } else {
            valid = 1;
        }
    } while (valid == 0);

    return value;
}

int authenticateUser(void) {
    StringPassword inputPassword;
    int attemptCount = 0;

    printf("=== Master Password Authentication ===\n");
    printf("(Demo master password: %s)\n\n", MASTER_PASSWORD);

    while (attemptCount < MAX_LOGIN_ATTEMPTS) {
        printf("Attempt %d of %d\n", attemptCount + 1, MAX_LOGIN_ATTEMPTS);
        printf("Enter master password: ");
        if (scanf("%29s", inputPassword) != 1) {
            clearInputBuffer();
            return 0;
        }
        clearInputBuffer();

        if (strcmp(inputPassword, MASTER_PASSWORD) == 0) {
            printf("Authentication successful!\n\n");
            return 1;
        }

        attemptCount++;
        if (attemptCount < MAX_LOGIN_ATTEMPTS) {
            printf("Incorrect password. %d attempt(s) remaining.\n\n",
                   MAX_LOGIN_ATTEMPTS - attemptCount);
        } else {
            printf("ACCOUNT LOCKED! Maximum login attempts exceeded.\n");
            return 0;
        }
    }

    return 0;
}

int calculatePasswordStrength(const char password[]) {
    int length = (int)strlen(password);
    int hasUpper = 0, hasLower = 0, hasDigit = 0, hasSpecial = 0;
    int score = 0;
    int i = 0;

    for (i = 0; i < length; i++) {
        char ch = password[i];
        if (ch >= 'A' && ch <= 'Z') hasUpper = 1;
        else if (ch >= 'a' && ch <= 'z') hasLower = 1;
        else if (ch >= '0' && ch <= '9') hasDigit = 1;
        else hasSpecial = 1;
    }

    if (length >= 8) score += 30;
    else if (length >= MIN_PASSWORD_LENGTH) score += 15;

    if (hasUpper == 1 && hasLower == 1) score += 25;
    else if (hasUpper == 1 || hasLower == 1) score += 10;

    if (hasDigit == 1) score += 20;
    if (hasSpecial == 1) score += 25;

    return score;
}

/* Populate a Credential struct and store it into vault[count] */
int addCredential(Credential vault[], int count) {
    Credential item = {"", "", "", 0};

    if (count >= MAX_CREDENTIALS) {
        printf("\nVault is full! Cannot store more than %d credentials.\n", MAX_CREDENTIALS);
        return count;
    }

    printf("\n=== Add New Credential ===\n");
    printf("Enter account name (no spaces): ");
    scanf("%29s", item.accountName);
    clearInputBuffer();

    printf("Enter username (no spaces): ");
    scanf("%29s", item.username);
    clearInputBuffer();

    printf("Enter password (no spaces): ");
    scanf("%29s", item.password);
    clearInputBuffer();

    item.strengthScore = calculatePasswordStrength(item.password);
    vault[count] = item;

    printf("Credential '%s' stored! Strength: %d/100 (%s)\n",
           vault[count].accountName,
           vault[count].strengthScore,
           (vault[count].strengthScore >= STRONG_PASSWORD_SCORE) ? "STRONG" :
           (vault[count].strengthScore >= MEDIUM_PASSWORD_SCORE) ? "MEDIUM" : "WEAK");

    return count + 1;
}

void viewCredentials(const Credential vault[], int count) {
    int i = 0;

    printf("\n=== Stored Credentials (%d/%d) ===\n", count, MAX_CREDENTIALS);
    if (count == 0) {
        printf("No credentials stored yet.\n");
        return;
    }

    for (i = 0; i < count; i++) {
        printf("\nCredential #%d:\n", i + 1);
        printf("  Account Name: %s\n", vault[i].accountName);
        printf("  Username:     %s\n", vault[i].username);
        printf("  Password:     %s\n", vault[i].password);
        printf("  Strength:     %d/100 (%s)\n",
               vault[i].strengthScore,
               (vault[i].strengthScore >= STRONG_PASSWORD_SCORE) ? "STRONG" :
               (vault[i].strengthScore >= MEDIUM_PASSWORD_SCORE) ? "MEDIUM" : "WEAK");
    }
}

void updateCredential(Credential vault[], int count) {
    int idx = 0;

    if (count == 0) {
        printf("\nNo credentials stored to update.\n");
        return;
    }

    viewCredentials(vault, count);
    printf("\nSelect credential number to update (1-%d): ", count);
    idx = readIntInRange(1, count) - 1;

    printf("Updating '%s':\n", vault[idx].accountName);
    printf("Enter new username (no spaces): ");
    scanf("%29s", vault[idx].username);
    clearInputBuffer();

    printf("Enter new password (no spaces): ");
    scanf("%29s", vault[idx].password);
    clearInputBuffer();

    vault[idx].strengthScore = calculatePasswordStrength(vault[idx].password);
    printf("Credential '%s' updated! New strength: %d/100\n",
           vault[idx].accountName, vault[idx].strengthScore);
}

/* Delete selected record by shifting subsequent structs left via assignment */
int deleteCredential(Credential vault[], int count) {
    int idx = 0;
    int i = 0;
    StringName deletedName;

    if (count == 0) {
        printf("\nNo credentials stored to delete.\n");
        return count;
    }

    viewCredentials(vault, count);
    printf("\nSelect credential number to delete (1-%d): ", count);
    idx = readIntInRange(1, count) - 1;

    strcpy(deletedName, vault[idx].accountName);
    for (i = idx; i < count - 1; i++) {
        vault[i] = vault[i + 1];
    }

    printf("Credential '%s' deleted successfully!\n", deletedName);
    return count - 1;
}

int main(void) {
    Credential vault[MAX_CREDENTIALS];
    int credentialCount = 0;
    int choice = 0;
    int running = 1;

    printf("===================== %s ======================\n", VERSION);
    printf("Module 5.0: typedef & Basic Structures\n\n");

    if (authenticateUser() == 0) {
        return 1;
    }

    while (running == 1) {
        printf("\n=== SecureVault Main Menu ===\n");
        printf("1. Add Account Credential\n");
        printf("2. View All Stored Credentials\n");
        printf("3. Update Account Credential\n");
        printf("4. Delete Account Credential\n");
        printf("5. Exit\n");
        printf("Enter your choice (1-5): ");
        choice = readIntInRange(1, 5);

        switch (choice) {
            case 1: credentialCount = addCredential(vault, credentialCount); break;
            case 2: viewCredentials(vault, credentialCount); break;
            case 3: updateCredential(vault, credentialCount); break;
            case 4: credentialCount = deleteCredential(vault, credentialCount); break;
            case 5:
                running = 0;
                printf("Exiting SecureVault. Goodbye!\n");
                break;
            default:
                printf("Invalid choice.\n");
                break;
        }
    }

    return 0;
}
