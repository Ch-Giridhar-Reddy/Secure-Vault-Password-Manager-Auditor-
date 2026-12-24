/*
 * SecureVault v4.2 - Module 4: Complete Array/String CRUD, Cipher & Audit
 * Extends v4.1 with update/delete via 2D array shifting, a printable-ASCII
 * Caesar cipher, an in-memory access log array, and a vault audit summary.
 */

#include <stdio.h>
#include <string.h>

#define VERSION "SecureVault v4.2"
#define MAX_LOGIN_ATTEMPTS 3
#define MASTER_PASSWORD "Vault@123"
#define MAX_ACCOUNTS 15
#define MAX_NAME_LENGTH 30
#define MAX_USERNAME_LENGTH 30
#define MAX_PASSWORD_LENGTH 30
#define MAX_LOGS 50
#define MAX_LOG_LEN 64
#define MIN_PASSWORD_LENGTH 6
#define STRONG_PASSWORD_SCORE 70
#define MEDIUM_PASSWORD_SCORE 40
#define CAESAR_SHIFT 7

void clearInputBuffer(void);
int readIntInRange(int minVal, int maxVal);
int appendLog(char accessLogs[][MAX_LOG_LEN], int logCount, const char message[]);
void encryptCaesar(const char plain[], char cipher[]);
void decryptCaesar(const char cipher[], char plain[]);
int authenticateUser(char accessLogs[][MAX_LOG_LEN], int logCount);
int calculatePasswordStrength(const char password[]);
int addAccount(char accountNames[][MAX_NAME_LENGTH],
               char usernames[][MAX_USERNAME_LENGTH],
               char encPasswords[][MAX_PASSWORD_LENGTH],
               int strengthScores[],
               int count);
void viewAccounts(char accountNames[][MAX_NAME_LENGTH],
                  char usernames[][MAX_USERNAME_LENGTH],
                  char encPasswords[][MAX_PASSWORD_LENGTH],
                  int strengthScores[],
                  int count);
void updateAccount(char accountNames[][MAX_NAME_LENGTH],
                   char usernames[][MAX_USERNAME_LENGTH],
                   char encPasswords[][MAX_PASSWORD_LENGTH],
                   int strengthScores[],
                   int count);
int deleteAccount(char accountNames[][MAX_NAME_LENGTH],
                  char usernames[][MAX_USERNAME_LENGTH],
                  char encPasswords[][MAX_PASSWORD_LENGTH],
                  int strengthScores[],
                  int count);
int findDuplicatePasswords(char accountNames[][MAX_NAME_LENGTH],
                           char encPasswords[][MAX_PASSWORD_LENGTH],
                           int count);
void generateAuditSummary(char accountNames[][MAX_NAME_LENGTH],
                          char encPasswords[][MAX_PASSWORD_LENGTH],
                          int strengthScores[],
                          int count,
                          int logCount);
void viewAccessLogs(char accessLogs[][MAX_LOG_LEN], int logCount);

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

/* Append an event entry to the 2D access log array if space remains */
int appendLog(char accessLogs[][MAX_LOG_LEN], int logCount, const char message[]) {
    if (logCount < MAX_LOGS) {
        strncpy(accessLogs[logCount], message, MAX_LOG_LEN - 1);
        accessLogs[logCount][MAX_LOG_LEN - 1] = '\0';
        return logCount + 1;
    }
    return logCount;
}

/* Shift printable ASCII chars (33..126) forward modulo 94 to avoid '\0'/spaces */
void encryptCaesar(const char plain[], char cipher[]) {
    int len = (int)strlen(plain);
    int i = 0;
    for (i = 0; i < len; i++) {
        if (plain[i] >= 33 && plain[i] <= 126) {
            cipher[i] = (char)(33 + ((plain[i] - 33 + CAESAR_SHIFT) % 94));
        } else {
            cipher[i] = plain[i];
        }
    }
    cipher[len] = '\0';
}

/* Reverse the printable ASCII Caesar shift */
void decryptCaesar(const char cipher[], char plain[]) {
    int len = (int)strlen(cipher);
    int i = 0;
    for (i = 0; i < len; i++) {
        if (cipher[i] >= 33 && cipher[i] <= 126) {
            plain[i] = (char)(33 + ((cipher[i] - 33 - CAESAR_SHIFT + 94) % 94));
        } else {
            plain[i] = cipher[i];
        }
    }
    plain[len] = '\0';
}

/* Returns updated logCount on login success, or -1 if locked out */
int authenticateUser(char accessLogs[][MAX_LOG_LEN], int logCount) {
    char inputPassword[MAX_PASSWORD_LENGTH];
    int attemptCount = 0;

    printf("=== Master Password Authentication ===\n");
    printf("(Demo master password: %s)\n\n", MASTER_PASSWORD);

    while (attemptCount < MAX_LOGIN_ATTEMPTS) {
        printf("Attempt %d of %d\n", attemptCount + 1, MAX_LOGIN_ATTEMPTS);
        printf("Enter master password: ");
        if (scanf("%29s", inputPassword) != 1) {
            clearInputBuffer();
            return -1;
        }
        clearInputBuffer();

        if (strcmp(inputPassword, MASTER_PASSWORD) == 0) {
            printf("Authentication successful!\n\n");
            logCount = appendLog(accessLogs, logCount, "LOGIN SUCCESS");
            return logCount;
        }

        attemptCount++;
        logCount = appendLog(accessLogs, logCount, "LOGIN FAILED - Incorrect master password");
        if (attemptCount < MAX_LOGIN_ATTEMPTS) {
            printf("Incorrect password. %d attempt(s) remaining.\n\n",
                   MAX_LOGIN_ATTEMPTS - attemptCount);
        } else {
            printf("ACCOUNT LOCKED! Maximum login attempts exceeded.\n");
            return -1;
        }
    }

    return -1;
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

int addAccount(char accountNames[][MAX_NAME_LENGTH],
               char usernames[][MAX_USERNAME_LENGTH],
               char encPasswords[][MAX_PASSWORD_LENGTH],
               int strengthScores[],
               int count) {
    char plainPass[MAX_PASSWORD_LENGTH];

    if (count >= MAX_ACCOUNTS) {
        printf("\nVault is full! Maximum %d accounts allowed.\n", MAX_ACCOUNTS);
        return count;
    }

    printf("\n=== Add New Account ===\n");
    printf("Enter account name (no spaces): ");
    scanf("%29s", accountNames[count]);
    clearInputBuffer();

    printf("Enter username (no spaces): ");
    scanf("%29s", usernames[count]);
    clearInputBuffer();

    printf("Enter password (no spaces): ");
    scanf("%29s", plainPass);
    clearInputBuffer();

    strengthScores[count] = calculatePasswordStrength(plainPass);
    encryptCaesar(plainPass, encPasswords[count]);

    printf("Account '%s' encrypted & stored! Strength: %d/100 (%s)\n",
           accountNames[count],
           strengthScores[count],
           (strengthScores[count] >= STRONG_PASSWORD_SCORE) ? "STRONG" :
           (strengthScores[count] >= MEDIUM_PASSWORD_SCORE) ? "MEDIUM" : "WEAK");

    return count + 1;
}

void viewAccounts(char accountNames[][MAX_NAME_LENGTH],
                  char usernames[][MAX_USERNAME_LENGTH],
                  char encPasswords[][MAX_PASSWORD_LENGTH],
                  int strengthScores[],
                  int count) {
    int i = 0;
    char plainPass[MAX_PASSWORD_LENGTH];
    char tag[MAX_NAME_LENGTH + MAX_USERNAME_LENGTH + 5];

    printf("\n=== Stored Accounts (%d/%d) ===\n", count, MAX_ACCOUNTS);
    if (count == 0) {
        printf("No accounts stored yet.\n");
        return;
    }

    for (i = 0; i < count; i++) {
        decryptCaesar(encPasswords[i], plainPass);
        strcpy(tag, accountNames[i]);
        strcat(tag, " (");
        strcat(tag, usernames[i]);
        strcat(tag, ")");

        printf("\nAccount #%d: %s\n", i + 1, tag);
        printf("  Decrypted Password: %s\n", plainPass);
        printf("  Encrypted Cipher:   %s\n", encPasswords[i]);
        printf("  Strength:           %d/100 (%s)\n",
               strengthScores[i],
               (strengthScores[i] >= STRONG_PASSWORD_SCORE) ? "STRONG" :
               (strengthScores[i] >= MEDIUM_PASSWORD_SCORE) ? "MEDIUM" : "WEAK");
    }
}

void updateAccount(char accountNames[][MAX_NAME_LENGTH],
                   char usernames[][MAX_USERNAME_LENGTH],
                   char encPasswords[][MAX_PASSWORD_LENGTH],
                   int strengthScores[],
                   int count) {
    int idx = 0;
    char newUser[MAX_USERNAME_LENGTH];
    char newPass[MAX_PASSWORD_LENGTH];

    if (count == 0) {
        printf("\nNo accounts stored to update.\n");
        return;
    }

    viewAccounts(accountNames, usernames, encPasswords, strengthScores, count);
    printf("\nSelect account number to update (1-%d): ", count);
    idx = readIntInRange(1, count) - 1;

    printf("Updating '%s':\n", accountNames[idx]);
    printf("Enter new username (no spaces): ");
    scanf("%29s", newUser);
    clearInputBuffer();

    printf("Enter new password (no spaces): ");
    scanf("%29s", newPass);
    clearInputBuffer();

    strcpy(usernames[idx], newUser);
    strengthScores[idx] = calculatePasswordStrength(newPass);
    encryptCaesar(newPass, encPasswords[idx]);

    printf("Account '%s' updated! New strength: %d/100\n",
           accountNames[idx], strengthScores[idx]);
}

/* Remove selected row by shifting all subsequent rows left by one index */
int deleteAccount(char accountNames[][MAX_NAME_LENGTH],
                  char usernames[][MAX_USERNAME_LENGTH],
                  char encPasswords[][MAX_PASSWORD_LENGTH],
                  int strengthScores[],
                  int count) {
    int idx = 0;
    int i = 0;
    char deletedName[MAX_NAME_LENGTH];

    if (count == 0) {
        printf("\nNo accounts stored to delete.\n");
        return count;
    }

    viewAccounts(accountNames, usernames, encPasswords, strengthScores, count);
    printf("\nSelect account number to delete (1-%d): ", count);
    idx = readIntInRange(1, count) - 1;

    strcpy(deletedName, accountNames[idx]);
    for (i = idx; i < count - 1; i++) {
        strcpy(accountNames[i], accountNames[i + 1]);
        strcpy(usernames[i], usernames[i + 1]);
        strcpy(encPasswords[i], encPasswords[i + 1]);
        strengthScores[i] = strengthScores[i + 1];
    }

    printf("Account '%s' deleted successfully!\n", deletedName);
    return count - 1;
}

int findDuplicatePasswords(char accountNames[][MAX_NAME_LENGTH],
                           char encPasswords[][MAX_PASSWORD_LENGTH],
                           int count) {
    int duplicatePairs = 0;
    int i = 0, j = 0;

    printf("\n=== Duplicate Password Detection ===\n");
    for (i = 0; i < count; i++) {
        for (j = i + 1; j < count; j++) {
            /* Deterministic Caesar cipher preserves equality between plaintexts */
            if (strcmp(encPasswords[i], encPasswords[j]) == 0) {
                printf("DUPLICATE: '%s' and '%s' share the same password!\n",
                       accountNames[i], accountNames[j]);
                duplicatePairs++;
            }
        }
    }

    if (duplicatePairs == 0) {
        printf("No duplicate passwords found. Great!\n");
    }

    return duplicatePairs;
}

void generateAuditSummary(char accountNames[][MAX_NAME_LENGTH],
                          char encPasswords[][MAX_PASSWORD_LENGTH],
                          int strengthScores[],
                          int count,
                          int logCount) {
    int weak = 0, medium = 0, strong = 0, totalScore = 0;
    int duplicates = 0;
    int i = 0;
    float avgScore = 0.0f;

    printf("\n================ Security Audit Summary ================\n");
    if (count == 0) {
        printf("Vault is empty. Add credentials to run an audit.\n");
        printf("Session Access Log Entries: %d\n", logCount);
        printf("========================================================\n");
        return;
    }

    for (i = 0; i < count; i++) {
        totalScore += strengthScores[i];
        if (strengthScores[i] >= STRONG_PASSWORD_SCORE) {
            strong++;
        } else if (strengthScores[i] >= MEDIUM_PASSWORD_SCORE) {
            medium++;
        } else {
            weak++;
            printf("  [WEAK] %s (Score: %d/100)\n", accountNames[i], strengthScores[i]);
        }
    }

    duplicates = findDuplicatePasswords(accountNames, encPasswords, count);
    avgScore = (float)totalScore / (float)count;

    printf("\n--- Audit Metrics ---\n");
    printf("Total Accounts:       %d\n", count);
    printf("Strong Passwords:     %d\n", strong);
    printf("Medium Passwords:     %d\n", medium);
    printf("Weak Passwords:       %d\n", weak);
    printf("Duplicate Pairs:      %d\n", duplicates);
    printf("Average Strength:     %.1f/100\n", avgScore);
    printf("Access Log Entries:   %d\n", logCount);
    printf("========================================================\n");
}

void viewAccessLogs(char accessLogs[][MAX_LOG_LEN], int logCount) {
    int i = 0;
    printf("\n=== Session Access Log (%d entries) ===\n", logCount);
    for (i = 0; i < logCount; i++) {
        printf("  %2d. %s\n", i + 1, accessLogs[i]);
    }
}

int main(void) {
    char accountNames[MAX_ACCOUNTS][MAX_NAME_LENGTH];
    char usernames[MAX_ACCOUNTS][MAX_USERNAME_LENGTH];
    char encPasswords[MAX_ACCOUNTS][MAX_PASSWORD_LENGTH];
    int strengthScores[MAX_ACCOUNTS];
    char accessLogs[MAX_LOGS][MAX_LOG_LEN];
    int accountCount = 0;
    int logCount = 0;
    int choice = 0;
    int running = 1;
    char testPass[MAX_PASSWORD_LENGTH];

    printf("===================== %s ======================\n", VERSION);
    printf("Module 4.2: Arrays, Strings, CRUD, Cipher & Security Audit\n\n");

    logCount = authenticateUser(accessLogs, logCount);
    if (logCount < 0) {
        return 1;
    }

    while (running == 1) {
        printf("\n=== SecureVault Main Menu ===\n");
        printf("1. Add Account Credential\n");
        printf("2. View All Stored Accounts\n");
        printf("3. Update Account Credential\n");
        printf("4. Delete Account Credential\n");
        printf("5. Check Password Strength\n");
        printf("6. Generate Security Audit Summary\n");
        printf("7. View Session Access Log\n");
        printf("8. Exit\n");
        printf("Enter your choice (1-8): ");
        choice = readIntInRange(1, 8);

        switch (choice) {
            case 1:
                accountCount = addAccount(accountNames, usernames, encPasswords,
                                          strengthScores, accountCount);
                logCount = appendLog(accessLogs, logCount, "ACTION: Added account credential");
                break;
            case 2:
                viewAccounts(accountNames, usernames, encPasswords,
                             strengthScores, accountCount);
                logCount = appendLog(accessLogs, logCount, "ACTION: Viewed stored accounts");
                break;
            case 3:
                updateAccount(accountNames, usernames, encPasswords,
                              strengthScores, accountCount);
                logCount = appendLog(accessLogs, logCount, "ACTION: Updated account credential");
                break;
            case 4:
                accountCount = deleteAccount(accountNames, usernames, encPasswords,
                                             strengthScores, accountCount);
                logCount = appendLog(accessLogs, logCount, "ACTION: Deleted account credential");
                break;
            case 5:
                printf("\nEnter password to evaluate: ");
                scanf("%29s", testPass);
                clearInputBuffer();
                {
                    int s = calculatePasswordStrength(testPass);
                    printf("Password Strength: %d/100 (%s)\n",
                           s, (s >= STRONG_PASSWORD_SCORE) ? "STRONG" :
                              (s >= MEDIUM_PASSWORD_SCORE) ? "MEDIUM" : "WEAK");
                }
                logCount = appendLog(accessLogs, logCount, "ACTION: Checked password strength");
                break;
            case 6:
                generateAuditSummary(accountNames, encPasswords, strengthScores,
                                     accountCount, logCount);
                logCount = appendLog(accessLogs, logCount, "ACTION: Generated security audit");
                break;
            case 7:
                viewAccessLogs(accessLogs, logCount);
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
