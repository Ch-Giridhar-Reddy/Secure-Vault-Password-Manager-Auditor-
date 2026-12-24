/*
 * SecureVault v5.1 - Module 5: Pointers, Pointer Arithmetic & Nested Structs
 * Extends v5.0 with pointer-based traversal (ptr++), arrow member access (->),
 * nested SecurityMeta metadata, and pointer-populated AuditReport summaries.
 */

#include <stdio.h>
#include <string.h>

#define VERSION "SecureVault v5.1"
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
    int strengthScore;
    int revisionCount;
    char ratingCode; /* 'S' = Strong, 'M' = Medium, 'W' = Weak */
} SecurityMeta;

typedef struct {
    StringName accountName;
    StringUsername username;
    StringPassword password;
    SecurityMeta meta;
} Credential;

typedef struct {
    int totalCredentials;
    int strongCount;
    int mediumCount;
    int weakCount;
    int duplicatePairs;
    float averageScore;
} AuditReport;

void clearInputBuffer(void);
int readIntInRange(int minVal, int maxVal);
int authenticateUser(void);
int calculatePasswordStrength(const char *password);
char getRatingCode(int score);
void addCredential(Credential *vault, int *count);
void viewCredentials(const Credential *vault, int count);
Credential *findCredentialByName(Credential *vault, int count, const char *name);
void updateCredential(Credential *vault, int count);
void deleteCredential(Credential *vault, int *count);
int findDuplicatePasswords(const Credential *vault, int count);
void generateAuditReport(const Credential *vault, int count, AuditReport *report);
void displayAuditReport(const AuditReport *report);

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

/* Walk the password string with a char pointer to compute score (0-100) */
int calculatePasswordStrength(const char *password) {
    const char *p = password;
    int length = 0;
    int hasUpper = 0, hasLower = 0, hasDigit = 0, hasSpecial = 0;
    int score = 0;

    while (*p != '\0') {
        if (*p >= 'A' && *p <= 'Z') hasUpper = 1;
        else if (*p >= 'a' && *p <= 'z') hasLower = 1;
        else if (*p >= '0' && *p <= '9') hasDigit = 1;
        else hasSpecial = 1;
        length++;
        p++;
    }

    if (length >= 8) score += 30;
    else if (length >= MIN_PASSWORD_LENGTH) score += 15;

    if (hasUpper == 1 && hasLower == 1) score += 25;
    else if (hasUpper == 1 || hasLower == 1) score += 10;

    if (hasDigit == 1) score += 20;
    if (hasSpecial == 1) score += 25;

    return score;
}

char getRatingCode(int score) {
    if (score >= STRONG_PASSWORD_SCORE) return 'S';
    if (score >= MEDIUM_PASSWORD_SCORE) return 'M';
    return 'W';
}

/* Write directly into the next free slot via pointer arithmetic */
void addCredential(Credential *vault, int *count) {
    Credential *current = NULL;

    if (*count >= MAX_CREDENTIALS) {
        printf("\nVault is full! Cannot store more than %d credentials.\n", MAX_CREDENTIALS);
        return;
    }

    current = vault + (*count);

    printf("\n=== Add New Credential ===\n");
    printf("Enter account name (no spaces): ");
    scanf("%29s", current->accountName);
    clearInputBuffer();

    printf("Enter username (no spaces): ");
    scanf("%29s", current->username);
    clearInputBuffer();

    printf("Enter password (no spaces): ");
    scanf("%29s", current->password);
    clearInputBuffer();

    current->meta.strengthScore = calculatePasswordStrength(current->password);
    current->meta.ratingCode = getRatingCode(current->meta.strengthScore);
    current->meta.revisionCount = 1;

    (*count)++;

    printf("Credential '%s' stored! Strength: %d/100 [%c]\n",
           current->accountName, current->meta.strengthScore, current->meta.ratingCode);
}

void viewCredentials(const Credential *vault, int count) {
    const Credential *ptr = vault;
    int i = 0;

    printf("\n=== Stored Credentials (%d/%d) ===\n", count, MAX_CREDENTIALS);
    if (count == 0) {
        printf("No credentials stored yet.\n");
        return;
    }

    for (i = 0; i < count; i++, ptr++) {
        printf("\nCredential #%d:\n", i + 1);
        printf("  Account Name: %s\n", ptr->accountName);
        printf("  Username:     %s\n", ptr->username);
        printf("  Password:     %s\n", ptr->password);
        printf("  Strength:     %d/100 [%c] (Rev %d)\n",
               ptr->meta.strengthScore, ptr->meta.ratingCode, ptr->meta.revisionCount);
    }
}

/* Return pointer to matching Credential, or NULL if not found */
Credential *findCredentialByName(Credential *vault, int count, const char *name) {
    Credential *ptr = vault;
    int i = 0;
    for (i = 0; i < count; i++, ptr++) {
        if (strcmp(ptr->accountName, name) == 0) {
            return ptr;
        }
    }
    return NULL;
}

void updateCredential(Credential *vault, int count) {
    StringName query;
    Credential *target = NULL;

    if (count == 0) {
        printf("\nNo credentials stored to update.\n");
        return;
    }

    printf("\nEnter exact account name to update: ");
    scanf("%29s", query);
    clearInputBuffer();

    target = findCredentialByName(vault, count, query);
    if (target == NULL) {
        printf("Account '%s' not found.\n", query);
        return;
    }

    printf("Updating '%s' (current username: %s):\n", target->accountName, target->username);
    printf("Enter new username (no spaces): ");
    scanf("%29s", target->username);
    clearInputBuffer();

    printf("Enter new password (no spaces): ");
    scanf("%29s", target->password);
    clearInputBuffer();

    target->meta.strengthScore = calculatePasswordStrength(target->password);
    target->meta.ratingCode = getRatingCode(target->meta.strengthScore);
    target->meta.revisionCount++;

    printf("Updated '%s'! Strength: %d/100 [%c] (Rev %d)\n",
           target->accountName, target->meta.strengthScore,
           target->meta.ratingCode, target->meta.revisionCount);
}

void deleteCredential(Credential *vault, int *count) {
    int idx = 0;
    int i = 0;
    StringName deletedName;

    if (*count == 0) {
        printf("\nNo credentials stored to delete.\n");
        return;
    }

    viewCredentials(vault, *count);
    printf("\nSelect credential number to delete (1-%d): ", *count);
    idx = readIntInRange(1, *count) - 1;

    strcpy(deletedName, (vault + idx)->accountName);
    for (i = idx; i < (*count) - 1; i++) {
        *(vault + i) = *(vault + i + 1);
    }
    (*count)--;

    printf("Credential '%s' deleted successfully!\n", deletedName);
}

int findDuplicatePasswords(const Credential *vault, int count) {
    int duplicateCount = 0;
    int i = 0, j = 0;

    printf("\n=== Duplicate Password Detection ===\n");
    for (i = 0; i < count; i++) {
        for (j = i + 1; j < count; j++) {
            if (strcmp((vault + i)->password, (vault + j)->password) == 0) {
                printf("DUPLICATE: '%s' and '%s' share the same password!\n",
                       (vault + i)->accountName, (vault + j)->accountName);
                duplicateCount++;
            }
        }
    }

    if (duplicateCount == 0) {
        printf("No duplicate passwords found. Good!\n");
    }

    return duplicateCount;
}

/* Populate the caller's AuditReport struct through its pointer */
void generateAuditReport(const Credential *vault, int count, AuditReport *report) {
    int i = 0, j = 0;
    int totalScore = 0;

    report->totalCredentials = count;
    report->strongCount = 0;
    report->mediumCount = 0;
    report->weakCount = 0;
    report->duplicatePairs = 0;
    report->averageScore = 0.0f;

    for (i = 0; i < count; i++) {
        const Credential *c = vault + i;
        totalScore += c->meta.strengthScore;

        if (c->meta.strengthScore >= STRONG_PASSWORD_SCORE) {
            report->strongCount++;
        } else if (c->meta.strengthScore >= MEDIUM_PASSWORD_SCORE) {
            report->mediumCount++;
        } else {
            report->weakCount++;
        }

        for (j = i + 1; j < count; j++) {
            if (strcmp(c->password, (vault + j)->password) == 0) {
                report->duplicatePairs++;
            }
        }
    }

    if (count > 0) {
        report->averageScore = (float)totalScore / (float)count;
    }
}

void displayAuditReport(const AuditReport *report) {
    printf("\n================ Security Audit Report ================\n");
    printf("Total Credentials:   %d\n", report->totalCredentials);
    printf("Strong Passwords:    %d\n", report->strongCount);
    printf("Medium Passwords:    %d\n", report->mediumCount);
    printf("Weak Passwords:      %d\n", report->weakCount);
    printf("Duplicate Pairs:     %d\n", report->duplicatePairs);
    printf("Average Strength:    %.1f/100\n", report->averageScore);
    printf("=======================================================\n");
}

int main(void) {
    Credential vault[MAX_CREDENTIALS];
    int credentialCount = 0;
    AuditReport auditReport;
    int choice = 0;
    int running = 1;

    printf("===================== %s ======================\n", VERSION);
    printf("Module 5.1: Pointers, Pointer Arithmetic & Nested Structures\n\n");

    if (authenticateUser() == 0) {
        return 1;
    }

    while (running == 1) {
        printf("\n=== SecureVault Main Menu ===\n");
        printf("1. Add Account Credential\n");
        printf("2. View All Stored Credentials\n");
        printf("3. Search & Update Credential (by Name)\n");
        printf("4. Delete Credential\n");
        printf("5. Check Password Strength\n");
        printf("6. Check for Duplicate Passwords\n");
        printf("7. Generate Audit Report\n");
        printf("8. Exit\n");
        printf("Enter your choice (1-8): ");
        choice = readIntInRange(1, 8);

        switch (choice) {
            case 1: addCredential(vault, &credentialCount); break;
            case 2: viewCredentials(vault, credentialCount); break;
            case 3: updateCredential(vault, credentialCount); break;
            case 4: deleteCredential(vault, &credentialCount); break;
            case 5: {
                StringPassword tempPassword;
                int score = 0;
                printf("\nEnter password to check strength: ");
                scanf("%29s", tempPassword);
                clearInputBuffer();
                score = calculatePasswordStrength(tempPassword);
                printf("Strength: %d/100 [%c]\n", score, getRatingCode(score));
                break;
            }
            case 6:
                if (credentialCount == 0) {
                    printf("\nNo credentials stored to check.\n");
                } else {
                    findDuplicatePasswords(vault, credentialCount);
                }
                break;
            case 7:
                generateAuditReport(vault, credentialCount, &auditReport);
                displayAuditReport(&auditReport);
                break;
            case 8:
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
