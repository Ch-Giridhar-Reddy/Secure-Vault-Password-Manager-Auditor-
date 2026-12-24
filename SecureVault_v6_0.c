/*
 * SecureVault v6.0 - Extended Edition (File Handling & Persistent Vault)
 * Extends Modules 1-5 with file I/O for a one-time char[] master password
 * (master_password.dat), encrypted vault storage (vault_data.dat),
 * timestamped access logs (access_log.txt), and exported audit reports.
 */

#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <time.h>

#define VERSION "SecureVault v6.0"
#define MASTER_FILE "master_password.dat"
#define VAULT_FILE  "vault_data.dat"
#define LOG_FILE    "access_log.txt"
#define AUDIT_FILE  "audit_report.txt"

#define MAX_LOGIN_ATTEMPTS 3
#define MAX_CREDENTIALS 50
#define MAX_NAME_LENGTH 40
#define MAX_USERNAME_LENGTH 50
#define MAX_PASSWORD_LENGTH 50
#define MAX_HEX_LENGTH (MAX_PASSWORD_LENGTH * 2 + 1)

#define MIN_MASTER_LENGTH 6
#define MIN_PASSWORD_LENGTH 6
#define STRONG_PASSWORD_SCORE 70
#define MEDIUM_PASSWORD_SCORE 40

#define CIPHER_KEY "SecureVault#2026!Key"

typedef char StringName[MAX_NAME_LENGTH];
typedef char StringUsername[MAX_USERNAME_LENGTH];
typedef char StringPassword[MAX_PASSWORD_LENGTH];
typedef char StringHex[MAX_HEX_LENGTH];

typedef struct {
    StringName accountName;
    StringUsername username;
    StringHex encryptedPassword; /* XOR + hex encoded string */
    int strengthScore;
} Credential;

typedef struct {
    int totalCredentials;
    int strongCount;
    int mediumCount;
    int weakCount;
    int duplicatePairs;
    float averageScore;
} AuditSummary;

void getCurrentTimestamp(char *buffer, size_t size);
void appendAccessLog(const char *eventMessage);
int readLineSafe(char *buffer, size_t size);
int readIntInRange(int minVal, int maxVal);
int containsChar(const char *str, char target);
int containsWhitespace(const char *str);
int containsSubstringIgnoreCase(const char *haystack, const char *needle);

void encryptToHex(const char *plaintext, const char *key, char *hexOut, size_t hexOutSize);
int decryptFromHex(const char *hexIn, const char *key, char *plainOut, size_t plainOutSize);

int saveMasterPassword(const char *encryptedHex);
int loadMasterPassword(char *buffer, size_t size);
int setupFirstTimeMasterPassword(void);
int authenticateUser(void);

int loadVaultFromFile(Credential *vault, int *count);
int saveVaultToFile(const Credential *vault, int count);

int calculatePasswordStrength(const char *password);
const char *getStrengthLabel(int score);
void printDetailedStrengthReport(const char *password);
int findDuplicatePasswords(const Credential *vault, int count, int printDetails);
void computeAuditSummary(const Credential *vault, int count, AuditSummary *summary);
void generateAndExportAuditReport(const Credential *vault, int count);

void addCredential(Credential *vault, int *count);
void viewCredentials(const Credential *vault, int count);
void searchCredentials(const Credential *vault, int count);
void updateCredential(Credential *vault, int count);
void deleteCredential(Credential *vault, int *count);
void viewAccessLogFile(void);
int showMenu(void);

/* Format current local date and time as YYYY-MM-DD HH:MM:SS */
void getCurrentTimestamp(char *buffer, size_t size) {
    time_t now = time(NULL);
    struct tm *tmInfo = localtime(&now);
    if (tmInfo != NULL) {
        strftime(buffer, size, "%Y-%m-%d %H:%M:%S", tmInfo);
    } else {
        strncpy(buffer, "UNKNOWN-TIME", size - 1);
        buffer[size - 1] = '\0';
    }
}

/* Append one timestamped event line to access_log.txt */
void appendAccessLog(const char *eventMessage) {
    FILE *fp = fopen(LOG_FILE, "a");
    char timestamp[32];

    if (fp == NULL) {
        return;
    }

    getCurrentTimestamp(timestamp, sizeof(timestamp));
    fprintf(fp, "[%s] %s\n", timestamp, eventMessage);
    fclose(fp);
}

/* Read a line safely with fgets(), stripping line endings and extra input */
int readLineSafe(char *buffer, size_t size) {
    size_t len = 0;

    if (fgets(buffer, (int)size, stdin) == NULL) {
        buffer[0] = '\0';
        return 0;
    }

    len = strlen(buffer);
    if (len > 0 && buffer[len - 1] == '\n') {
        buffer[len - 1] = '\0';
        len--;
    } else {
        int ch = 0;
        while ((ch = getchar()) != '\n' && ch != EOF) { }
    }

    if (len > 0 && buffer[len - 1] == '\r') {
        buffer[len - 1] = '\0';
    }

    return 1;
}

/* Read an integer in [minVal, maxVal], rejecting trailing or non-numeric text */
int readIntInRange(int minVal, int maxVal) {
    char line[64];
    int value = 0;
    char extra = '\0';

    while (1) {
        if (!readLineSafe(line, sizeof(line))) {
            return minVal;
        }
        if (sscanf(line, " %d %c", &value, &extra) == 1 &&
            value >= minVal && value <= maxVal) {
            return value;
        }
        printf("Invalid input! Please enter a number (%d-%d): ", minVal, maxVal);
    }
}

int containsChar(const char *str, char target) {
    while (*str != '\0') {
        if (*str == target) return 1;
        str++;
    }
    return 0;
}

int containsWhitespace(const char *str) {
    while (*str != '\0') {
        if (isspace((unsigned char)*str)) return 1;
        str++;
    }
    return 0;
}

/* Case-insensitive substring search for account lookup */
int containsSubstringIgnoreCase(const char *haystack, const char *needle) {
    size_t hLen = strlen(haystack);
    size_t nLen = strlen(needle);
    size_t i = 0, j = 0;

    if (nLen == 0) return 1;
    if (nLen > hLen) return 0;

    for (i = 0; i <= hLen - nLen; i++) {
        int match = 1;
        for (j = 0; j < nLen; j++) {
            if (tolower((unsigned char)haystack[i + j]) !=
                tolower((unsigned char)needle[j])) {
                match = 0;
                break;
            }
        }
        if (match) return 1;
    }
    return 0;
}

/* XOR each byte with key and encode as 2-digit uppercase hex to avoid '\0'/'\n' */
void encryptToHex(const char *plaintext, const char *key, char *hexOut, size_t hexOutSize) {
    size_t len = strlen(plaintext);
    size_t keyLen = strlen(key);
    size_t i = 0;
    size_t outPos = 0;

    for (i = 0; i < len && (outPos + 2) < hexOutSize; i++) {
        unsigned char encByte = (unsigned char)plaintext[i] ^ (unsigned char)key[i % keyLen];
        sprintf(hexOut + outPos, "%02X", encByte);
        outPos += 2;
    }
    hexOut[outPos] = '\0';
}

static int hexCharToInt(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

/* Decode hex pairs and reverse the symmetric XOR cipher */
int decryptFromHex(const char *hexIn, const char *key, char *plainOut, size_t plainOutSize) {
    size_t hexLen = strlen(hexIn);
    size_t keyLen = strlen(key);
    size_t i = 0;
    size_t outPos = 0;

    if (hexLen % 2 != 0) {
        plainOut[0] = '\0';
        return 0;
    }

    for (i = 0; i < hexLen && (outPos + 1) < plainOutSize; i += 2) {
        int hi = hexCharToInt(hexIn[i]);
        int lo = hexCharToInt(hexIn[i + 1]);
        unsigned char encByte = 0;
        if (hi < 0 || lo < 0) {
            plainOut[0] = '\0';
            return 0;
        }
        encByte = (unsigned char)((hi << 4) | lo);
        plainOut[outPos] = (char)(encByte ^ (unsigned char)key[outPos % keyLen]);
        outPos++;
    }
    plainOut[outPos] = '\0';
    return 1;
}

int saveMasterPassword(const char *encryptedHex) {
    FILE *fp = fopen(MASTER_FILE, "w");
    if (fp == NULL) {
        return 0;
    }
    fprintf(fp, "%s\n", encryptedHex);
    fclose(fp);
    return 1;
}

int loadMasterPassword(char *buffer, size_t size) {
    FILE *fp = fopen(MASTER_FILE, "r");
    size_t len = 0;

    if (fp == NULL) {
        return 0;
    }

    if (fgets(buffer, (int)size, fp) == NULL) {
        fclose(fp);
        return 0;
    }
    fclose(fp);

    len = strlen(buffer);
    while (len > 0 && (buffer[len - 1] == '\n' || buffer[len - 1] == '\r')) {
        buffer[len - 1] = '\0';
        len--;
    }

    return (len > 0) ? 1 : 0;
}

/* One-time setup: validate and confirm master password before persisting it */
int setupFirstTimeMasterPassword(void) {
    StringPassword newPass;
    StringPassword confirmPass;
    StringHex encryptedMaster;

    printf("=== First-Time Master Password Setup ===\n");
    printf("No master password found (%s).\n", MASTER_FILE);
    printf("Create a master password (letters, digits & symbols allowed, no spaces,\n");
    printf("minimum %d characters). Once set, it remains constant for future logins.\n\n",
           MIN_MASTER_LENGTH);

    while (1) {
        int score = 0;

        printf("Create master password: ");
        if (!readLineSafe(newPass, sizeof(newPass))) {
            return 0;
        }

        if ((int)strlen(newPass) < MIN_MASTER_LENGTH) {
            printf("Too short! Master password must be at least %d characters.\n\n",
                   MIN_MASTER_LENGTH);
            continue;
        }

        if (containsWhitespace(newPass)) {
            printf("Master password cannot contain spaces. Try again.\n\n");
            continue;
        }

        score = calculatePasswordStrength(newPass);
        printf("Master password strength: %d/100 (%s)\n", score, getStrengthLabel(score));
        if (score < MEDIUM_PASSWORD_SCORE) {
            printf("Tip: Mix uppercase, lowercase, numbers, and symbols for better security.\n");
        }

        printf("Confirm master password: ");
        if (!readLineSafe(confirmPass, sizeof(confirmPass))) {
            return 0;
        }

        if (strcmp(newPass, confirmPass) != 0) {
            printf("Passwords do not match! Please try again.\n\n");
            continue;
        }

        encryptToHex(newPass, CIPHER_KEY, encryptedMaster, sizeof(encryptedMaster));
        if (!saveMasterPassword(encryptedMaster)) {
            printf("Error: Could not write to %s.\n", MASTER_FILE);
            return 0;
        }

        appendAccessLog("FIRST-TIME SETUP: Master password created and encrypted");
        printf("\nMaster password saved securely to %s!\n", MASTER_FILE);
        printf("It will be used as your constant master password for all future logins.\n\n");
        return 1;
    }
}

/* Run first-time setup if needed, otherwise verify against saved constant password */
int authenticateUser(void) {
    StringHex storedEncryptedMaster;
    StringPassword inputPassword;
    StringHex encryptedInput;
    int attemptCount = 0;

    if (!loadMasterPassword(storedEncryptedMaster, sizeof(storedEncryptedMaster))) {
        return setupFirstTimeMasterPassword();
    }

    printf("=== Master Password Authentication ===\n");
    while (attemptCount < MAX_LOGIN_ATTEMPTS) {
        printf("Attempt %d of %d\n", attemptCount + 1, MAX_LOGIN_ATTEMPTS);
        printf("Enter master password: ");
        if (!readLineSafe(inputPassword, sizeof(inputPassword))) {
            return 0;
        }

        encryptToHex(inputPassword, CIPHER_KEY, encryptedInput, sizeof(encryptedInput));

        if (strcmp(encryptedInput, storedEncryptedMaster) == 0) {
            appendAccessLog("LOGIN SUCCESS");
            printf("Authentication successful! Welcome back to SecureVault.\n\n");
            return 1;
        }

        attemptCount++;
        if (attemptCount < MAX_LOGIN_ATTEMPTS) {
            char msg[64];
            sprintf(msg, "LOGIN FAILED (Attempt %d of %d)", attemptCount, MAX_LOGIN_ATTEMPTS);
            appendAccessLog(msg);
            printf("Incorrect master password. %d attempt(s) remaining.\n\n",
                   MAX_LOGIN_ATTEMPTS - attemptCount);
        } else {
            appendAccessLog("ACCOUNT LOCKED - Maximum failed login attempts exceeded");
            printf("ACCOUNT LOCKED! Maximum login attempts (%d) exceeded.\n",
                   MAX_LOGIN_ATTEMPTS);
            return 0;
        }
    }

    return 0;
}

/* Persist all records as pipe-delimited lines: account|username|hexCipher|score */
int saveVaultToFile(const Credential *vault, int count) {
    FILE *fp = fopen(VAULT_FILE, "w");
    int i = 0;

    if (fp == NULL) {
        printf("Warning: Unable to save vault to %s.\n", VAULT_FILE);
        return 0;
    }

    for (i = 0; i < count; i++) {
        fprintf(fp, "%s|%s|%s|%d\n",
                vault[i].accountName,
                vault[i].username,
                vault[i].encryptedPassword,
                vault[i].strengthScore);
    }

    fclose(fp);
    return 1;
}

/* Parse saved records from vault_data.dat into memory */
int loadVaultFromFile(Credential *vault, int *count) {
    FILE *fp = fopen(VAULT_FILE, "r");
    char line[256];
    *count = 0;

    if (fp == NULL) {
        return 0;
    }

    while (*count < MAX_CREDENTIALS && fgets(line, sizeof(line), fp) != NULL) {
        char *p1 = NULL;
        char *p2 = NULL;
        char *p3 = NULL;
        Credential item;
        size_t len = strlen(line);

        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[len - 1] = '\0';
            len--;
        }
        if (len == 0) continue;

        p1 = strchr(line, '|');
        if (p1 == NULL) continue;
        *p1 = '\0';

        p2 = strchr(p1 + 1, '|');
        if (p2 == NULL) continue;
        *p2 = '\0';

        p3 = strchr(p2 + 1, '|');
        if (p3 == NULL) continue;
        *p3 = '\0';

        strncpy(item.accountName, line, MAX_NAME_LENGTH - 1);
        item.accountName[MAX_NAME_LENGTH - 1] = '\0';

        strncpy(item.username, p1 + 1, MAX_USERNAME_LENGTH - 1);
        item.username[MAX_USERNAME_LENGTH - 1] = '\0';

        strncpy(item.encryptedPassword, p2 + 1, MAX_HEX_LENGTH - 1);
        item.encryptedPassword[MAX_HEX_LENGTH - 1] = '\0';

        item.strengthScore = 0;
        sscanf(p3 + 1, "%d", &item.strengthScore);

        vault[*count] = item;
        (*count)++;
    }

    fclose(fp);
    return 1;
}

int calculatePasswordStrength(const char *password) {
    int length = (int)strlen(password);
    int hasUpper = 0, hasLower = 0, hasDigit = 0, hasSpecial = 0;
    int score = 0;
    int i = 0;

    for (i = 0; i < length; i++) {
        unsigned char ch = (unsigned char)password[i];
        if (isupper(ch)) hasUpper = 1;
        else if (islower(ch)) hasLower = 1;
        else if (isdigit(ch)) hasDigit = 1;
        else hasSpecial = 1;
    }

    if (length >= 8) score += 30;
    else if (length >= MIN_PASSWORD_LENGTH) score += 15;

    if (hasUpper && hasLower) score += 25;
    else if (hasUpper || hasLower) score += 10;

    if (hasDigit) score += 20;
    if (hasSpecial) score += 25;

    return score;
}

const char *getStrengthLabel(int score) {
    if (score >= STRONG_PASSWORD_SCORE) return "STRONG";
    if (score >= MEDIUM_PASSWORD_SCORE) return "MEDIUM";
    return "WEAK";
}

void printDetailedStrengthReport(const char *password) {
    int length = (int)strlen(password);
    int hasUpper = 0, hasLower = 0, hasDigit = 0, hasSpecial = 0;
    int score = calculatePasswordStrength(password);
    int barUnits = score / 10;
    int i = 0;

    for (i = 0; i < length; i++) {
        unsigned char ch = (unsigned char)password[i];
        if (isupper(ch)) hasUpper = 1;
        else if (islower(ch)) hasLower = 1;
        else if (isdigit(ch)) hasDigit = 1;
        else hasSpecial = 1;
    }

    printf("\n=== Password Strength Evaluation ===\n");
    printf("Length:    %d characters (%s)\n", length, (length >= 8) ? "Good" : "Use 8+");
    printf("Uppercase: %s\n", hasUpper ? "Yes" : "No (add A-Z)");
    printf("Lowercase: %s\n", hasLower ? "Yes" : "No (add a-z)");
    printf("Digits:    %s\n", hasDigit ? "Yes" : "No (add 0-9)");
    printf("Symbols:   %s\n", hasSpecial ? "Yes" : "No (add !@#$...)");
    printf("Score:     %d/100 (%s)\n", score, getStrengthLabel(score));
    printf("Meter:     [");
    for (i = 0; i < 10; i++) {
        printf("%c", (i < barUnits) ? '#' : '-');
    }
    printf("]\n");
}

/* Decrypt pairs temporarily to identify reused passwords */
int findDuplicatePasswords(const Credential *vault, int count, int printDetails) {
    int duplicatePairs = 0;
    int i = 0, j = 0;

    if (printDetails) {
        printf("\n=== Duplicate Password Detection ===\n");
    }

    for (i = 0; i < count; i++) {
        StringPassword p1;
        decryptFromHex(vault[i].encryptedPassword, CIPHER_KEY, p1, sizeof(p1));
        for (j = i + 1; j < count; j++) {
            StringPassword p2;
            decryptFromHex(vault[j].encryptedPassword, CIPHER_KEY, p2, sizeof(p2));
            if (strcmp(p1, p2) == 0) {
                duplicatePairs++;
                if (printDetails) {
                    printf("  [DUPLICATE] '%s' (#%d) and '%s' (#%d) share the same password!\n",
                           vault[i].accountName, i + 1, vault[j].accountName, j + 1);
                }
            }
        }
    }

    if (printDetails && duplicatePairs == 0) {
        printf("No duplicate passwords found. Great!\n");
    }

    return duplicatePairs;
}

void computeAuditSummary(const Credential *vault, int count, AuditSummary *summary) {
    int i = 0;
    int totalScore = 0;

    summary->totalCredentials = count;
    summary->strongCount = 0;
    summary->mediumCount = 0;
    summary->weakCount = 0;
    summary->duplicatePairs = findDuplicatePasswords(vault, count, 0);
    summary->averageScore = 0.0f;

    for (i = 0; i < count; i++) {
        totalScore += vault[i].strengthScore;
        if (vault[i].strengthScore >= STRONG_PASSWORD_SCORE) {
            summary->strongCount++;
        } else if (vault[i].strengthScore >= MEDIUM_PASSWORD_SCORE) {
            summary->mediumCount++;
        } else {
            summary->weakCount++;
        }
    }

    if (count > 0) {
        summary->averageScore = (float)totalScore / (float)count;
    }
}

/* Display audit metrics and export the full report to audit_report.txt */
void generateAndExportAuditReport(const Credential *vault, int count) {
    AuditSummary summary;
    char timestamp[32];
    const char *overallStatus = "GOOD";
    FILE *fp = NULL;
    int i = 0, j = 0;

    computeAuditSummary(vault, count, &summary);
    getCurrentTimestamp(timestamp, sizeof(timestamp));

    if (count == 0) {
        overallStatus = "EMPTY";
    } else if (summary.weakCount > 0 || summary.duplicatePairs > 0) {
        overallStatus = "AT RISK";
    } else if (summary.mediumCount > 0) {
        overallStatus = "FAIR";
    }

    printf("\n================ SecureVault Security Audit Report ================\n");
    printf("Generated At:      %s\n", timestamp);
    printf("Overall Status:    %s\n", overallStatus);
    printf("Total Credentials: %d\n", summary.totalCredentials);
    printf("  Strong (>=70):   %d\n", summary.strongCount);
    printf("  Medium (40-69):  %d\n", summary.mediumCount);
    printf("  Weak   (<40):    %d\n", summary.weakCount);
    printf("Duplicate Pairs:   %d\n", summary.duplicatePairs);
    printf("Average Strength:  %.1f/100\n", summary.averageScore);

    if (summary.weakCount > 0) {
        printf("\nWeak Passwords Detected:\n");
        for (i = 0; i < count; i++) {
            if (vault[i].strengthScore < MEDIUM_PASSWORD_SCORE) {
                printf("  - %s (%s) : %d/100 [WEAK]\n",
                       vault[i].accountName, vault[i].username, vault[i].strengthScore);
            }
        }
    }

    if (summary.duplicatePairs > 0) {
        printf("\nDuplicate Password Pairs:\n");
        for (i = 0; i < count; i++) {
            StringPassword p1;
            decryptFromHex(vault[i].encryptedPassword, CIPHER_KEY, p1, sizeof(p1));
            for (j = i + 1; j < count; j++) {
                StringPassword p2;
                decryptFromHex(vault[j].encryptedPassword, CIPHER_KEY, p2, sizeof(p2));
                if (strcmp(p1, p2) == 0) {
                    printf("  - '%s' and '%s' reuse the same password\n",
                           vault[i].accountName, vault[j].accountName);
                }
            }
        }
    }
    printf("===================================================================\n");

    fp = fopen(AUDIT_FILE, "w");
    if (fp != NULL) {
        fprintf(fp, "================ SecureVault Security Audit Report ================\n");
        fprintf(fp, "Generated At:      %s\n", timestamp);
        fprintf(fp, "Overall Status:    %s\n", overallStatus);
        fprintf(fp, "Total Credentials: %d\n", summary.totalCredentials);
        fprintf(fp, "  Strong (>=70):   %d\n", summary.strongCount);
        fprintf(fp, "  Medium (40-69):  %d\n", summary.mediumCount);
        fprintf(fp, "  Weak   (<40):    %d\n", summary.weakCount);
        fprintf(fp, "Duplicate Pairs:   %d\n", summary.duplicatePairs);
        fprintf(fp, "Average Strength:  %.1f/100\n", summary.averageScore);

        if (summary.weakCount > 0) {
            fprintf(fp, "\nWeak Passwords:\n");
            for (i = 0; i < count; i++) {
                if (vault[i].strengthScore < MEDIUM_PASSWORD_SCORE) {
                    fprintf(fp, "  - %s (%s) : %d/100\n",
                            vault[i].accountName, vault[i].username, vault[i].strengthScore);
                }
            }
        }

        if (summary.duplicatePairs > 0) {
            fprintf(fp, "\nDuplicate Password Pairs:\n");
            for (i = 0; i < count; i++) {
                StringPassword p1;
                decryptFromHex(vault[i].encryptedPassword, CIPHER_KEY, p1, sizeof(p1));
                for (j = i + 1; j < count; j++) {
                    StringPassword p2;
                    decryptFromHex(vault[j].encryptedPassword, CIPHER_KEY, p2, sizeof(p2));
                    if (strcmp(p1, p2) == 0) {
                        fprintf(fp, "  - '%s' and '%s'\n",
                                vault[i].accountName, vault[j].accountName);
                    }
                }
            }
        }

        fprintf(fp, "===================================================================\n");
        fclose(fp);
        printf("Audit report saved to %s.\n", AUDIT_FILE);
    }

    appendAccessLog("AUDIT REPORT GENERATED");
}

void addCredential(Credential *vault, int *count) {
    Credential item;
    StringPassword plainPass;
    char logMsg[96];

    if (*count >= MAX_CREDENTIALS) {
        printf("\nVault is full! Maximum %d credentials allowed.\n", MAX_CREDENTIALS);
        return;
    }

    printf("\n=== Add New Account Credential ===\n");
    while (1) {
        printf("Enter account name (e.g., Gmail, GitHub): ");
        if (!readLineSafe(item.accountName, sizeof(item.accountName))) return;
        if (strlen(item.accountName) == 0 || containsChar(item.accountName, '|')) {
            printf("Account name cannot be empty or contain '|'. Try again.\n");
        } else {
            break;
        }
    }

    while (1) {
        printf("Enter username / email: ");
        if (!readLineSafe(item.username, sizeof(item.username))) return;
        if (strlen(item.username) == 0 || containsChar(item.username, '|')) {
            printf("Username cannot be empty or contain '|'. Try again.\n");
        } else {
            break;
        }
    }

    while (1) {
        printf("Enter password (no spaces): ");
        if (!readLineSafe(plainPass, sizeof(plainPass))) return;
        if (strlen(plainPass) == 0 || containsWhitespace(plainPass)) {
            printf("Password cannot be empty or contain spaces. Try again.\n");
        } else {
            break;
        }
    }

    item.strengthScore = calculatePasswordStrength(plainPass);
    encryptToHex(plainPass, CIPHER_KEY, item.encryptedPassword, sizeof(item.encryptedPassword));

    vault[*count] = item;
    (*count)++;

    saveVaultToFile(vault, *count);

    sprintf(logMsg, "ADDED CREDENTIAL: %s", item.accountName);
    appendAccessLog(logMsg);

    printf("\nCredential '%s' encrypted & saved to %s!\n", item.accountName, VAULT_FILE);
    printf("Password Strength: %d/100 (%s)\n",
           item.strengthScore, getStrengthLabel(item.strengthScore));
}

void viewCredentials(const Credential *vault, int count) {
    int i = 0;
    int reveal = 0;

    printf("\n=== Stored Credentials (%d/%d) ===\n", count, MAX_CREDENTIALS);
    if (count == 0) {
        printf("No credentials stored yet.\n");
        return;
    }

    printf("Show decrypted passwords? (1=Yes, 0=Mask as ********): ");
    reveal = readIntInRange(0, 1);

    for (i = 0; i < count; i++) {
        StringPassword decrypted;
        decryptFromHex(vault[i].encryptedPassword, CIPHER_KEY, decrypted, sizeof(decrypted));

        printf("\n#%d | %s\n", i + 1, vault[i].accountName);
        printf("  Username: %s\n", vault[i].username);
        printf("  Password: %s\n", reveal ? decrypted : "********");
        printf("  Strength: %d/100 (%s)\n",
               vault[i].strengthScore, getStrengthLabel(vault[i].strengthScore));
    }

    appendAccessLog(reveal ? "VIEWED CREDENTIALS (Unmasked)" : "VIEWED CREDENTIALS (Masked)");
}

void searchCredentials(const Credential *vault, int count) {
    StringName query;
    int i = 0;
    int found = 0;

    if (count == 0) {
        printf("\nNo credentials stored to search.\n");
        return;
    }

    printf("\nEnter account name keyword to search: ");
    if (!readLineSafe(query, sizeof(query)) || strlen(query) == 0) {
        printf("Search cancelled.\n");
        return;
    }

    printf("\n=== Search Results for '%s' ===\n", query);
    for (i = 0; i < count; i++) {
        if (containsSubstringIgnoreCase(vault[i].accountName, query)) {
            StringPassword decrypted;
            decryptFromHex(vault[i].encryptedPassword, CIPHER_KEY, decrypted, sizeof(decrypted));
            printf("\n#%d | %s\n", i + 1, vault[i].accountName);
            printf("  Username: %s\n", vault[i].username);
            printf("  Password: %s\n", decrypted);
            printf("  Strength: %d/100 (%s)\n",
                   vault[i].strengthScore, getStrengthLabel(vault[i].strengthScore));
            found++;
        }
    }

    if (found == 0) {
        printf("No matching accounts found.\n");
    }
}

void updateCredential(Credential *vault, int count) {
    int i = 0;
    int idx = 0;
    StringUsername newUser;
    StringPassword newPass;
    char logMsg[96];

    if (count == 0) {
        printf("\nNo credentials stored to update.\n");
        return;
    }

    printf("\n=== Update Credential ===\n");
    for (i = 0; i < count; i++) {
        printf("  %d. %s (%s)\n", i + 1, vault[i].accountName, vault[i].username);
    }
    printf("Select credential number to update (1-%d): ", count);
    idx = readIntInRange(1, count) - 1;

    printf("\nUpdating '%s' (leave blank to keep existing value):\n", vault[idx].accountName);

    while (1) {
        printf("New username [%s]: ", vault[idx].username);
        if (!readLineSafe(newUser, sizeof(newUser))) return;
        if (strlen(newUser) == 0) break;
        if (containsChar(newUser, '|')) {
            printf("Username cannot contain '|'. Try again.\n");
        } else {
            strcpy(vault[idx].username, newUser);
            break;
        }
    }

    while (1) {
        printf("New password (no spaces, leave blank to keep existing): ");
        if (!readLineSafe(newPass, sizeof(newPass))) return;
        if (strlen(newPass) == 0) break;
        if (containsWhitespace(newPass)) {
            printf("Password cannot contain spaces. Try again.\n");
        } else {
            vault[idx].strengthScore = calculatePasswordStrength(newPass);
            encryptToHex(newPass, CIPHER_KEY, vault[idx].encryptedPassword,
                         sizeof(vault[idx].encryptedPassword));
            break;
        }
    }

    saveVaultToFile(vault, count);
    sprintf(logMsg, "UPDATED CREDENTIAL: %s", vault[idx].accountName);
    appendAccessLog(logMsg);

    printf("Credential '%s' updated! Strength: %d/100 (%s)\n",
           vault[idx].accountName, vault[idx].strengthScore,
           getStrengthLabel(vault[idx].strengthScore));
}

void deleteCredential(Credential *vault, int *count) {
    int i = 0;
    int idx = 0;
    char confirm[16];
    StringName deletedName;
    char logMsg[96];

    if (*count == 0) {
        printf("\nNo credentials stored to delete.\n");
        return;
    }

    printf("\n=== Delete Credential ===\n");
    for (i = 0; i < *count; i++) {
        printf("  %d. %s (%s)\n", i + 1, vault[i].accountName, vault[i].username);
    }
    printf("Select credential number to delete (1-%d): ", *count);
    idx = readIntInRange(1, *count) - 1;

    printf("Are you sure you want to delete '%s'? (y/n): ", vault[idx].accountName);
    if (!readLineSafe(confirm, sizeof(confirm)) ||
        (confirm[0] != 'y' && confirm[0] != 'Y')) {
        printf("Deletion cancelled.\n");
        return;
    }

    strcpy(deletedName, vault[idx].accountName);
    for (i = idx; i < (*count) - 1; i++) {
        vault[i] = vault[i + 1];
    }
    (*count)--;

    saveVaultToFile(vault, *count);
    sprintf(logMsg, "DELETED CREDENTIAL: %s", deletedName);
    appendAccessLog(logMsg);

    printf("Credential '%s' deleted and vault file updated.\n", deletedName);
}

void viewAccessLogFile(void) {
    FILE *fp = fopen(LOG_FILE, "r");
    char line[256];
    int lineNum = 0;

    printf("\n=== Access Log (%s) ===\n", LOG_FILE);
    if (fp == NULL) {
        printf("No access log entries found yet.\n");
        return;
    }

    while (fgets(line, sizeof(line), fp) != NULL) {
        lineNum++;
        printf("  %2d. %s", lineNum, line);
    }
    fclose(fp);

    if (lineNum == 0) {
        printf("Access log is empty.\n");
    }
}

int showMenu(void) {
    printf("\n================ SecureVault v6.0 Menu ================\n");
    printf(" 1. Add Account Credential\n");
    printf(" 2. View All Stored Credentials\n");
    printf(" 3. Search Credential by Account Name\n");
    printf(" 4. Update Account Credential\n");
    printf(" 5. Delete Account Credential\n");
    printf(" 6. Evaluate Password Strength\n");
    printf(" 7. Detect Duplicate Passwords\n");
    printf(" 8. Generate & Export Security Audit Report\n");
    printf(" 9. View Access Log\n");
    printf("10. Exit\n");
    printf("=======================================================\n");
    printf("Enter your choice (1-10): ");
    return readIntInRange(1, 10);
}

int main(void) {
    Credential vault[MAX_CREDENTIALS];
    int credentialCount = 0;
    int choice = 0;
    int running = 1;

    printf("===================== %s ======================\n", VERSION);
    printf("Password Manager & Security Auditor (Persistent File Edition)\n\n");

    if (!authenticateUser()) {
        return 1;
    }

    if (loadVaultFromFile(vault, &credentialCount)) {
        printf("Loaded %d encrypted credential(s) from %s.\n", credentialCount, VAULT_FILE);
    }

    while (running == 1) {
        choice = showMenu();

        switch (choice) {
            case 1: addCredential(vault, &credentialCount); break;
            case 2: viewCredentials(vault, credentialCount); break;
            case 3: searchCredentials(vault, credentialCount); break;
            case 4: updateCredential(vault, credentialCount); break;
            case 5: deleteCredential(vault, &credentialCount); break;
            case 6: {
                StringPassword testPassword;
                printf("\nEnter password to evaluate: ");
                if (readLineSafe(testPassword, sizeof(testPassword)) && strlen(testPassword) > 0) {
                    printDetailedStrengthReport(testPassword);
                } else {
                    printf("No password entered.\n");
                }
                break;
            }
            case 7:
                if (credentialCount == 0) {
                    printf("\nNo credentials stored to check.\n");
                } else {
                    findDuplicatePasswords(vault, credentialCount, 1);
                }
                break;
            case 8: generateAndExportAuditReport(vault, credentialCount); break;
            case 9: viewAccessLogFile(); break;
            case 10:
                saveVaultToFile(vault, credentialCount);
                appendAccessLog("LOGOUT: Session closed cleanly");
                running = 0;
                printf("Vault saved. Exiting SecureVault. Goodbye!\n");
                break;
            default:
                printf("Invalid choice.\n");
                break;
        }
    }

    return 0;
}
