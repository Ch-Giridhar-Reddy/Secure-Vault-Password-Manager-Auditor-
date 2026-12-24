/*
 * SecureVault v5.2 - Module 5: Tagged Unions, Cipher & Complete Integration
 * Final strict Modules 1-5 build combining pointer-accessed nested structs,
 * a tagged union access log, Caesar cipher encryption, CRUD, and audit report.
 */

#include <stdio.h>
#include <string.h>

#define VERSION "SecureVault v5.2"
#define MAX_LOGIN_ATTEMPTS 3
#define MASTER_PASSWORD "Vault@123"
#define MAX_CREDENTIALS 20
#define MAX_NAME_LENGTH 30
#define MAX_USERNAME_LENGTH 30
#define MAX_PASSWORD_LENGTH 30
#define MAX_ACCESS_LOGS 100
#define MIN_PASSWORD_LENGTH 6
#define STRONG_PASSWORD_SCORE 70
#define MEDIUM_PASSWORD_SCORE 40
#define CAESAR_SHIFT 7

#define LOG_TYPE_SUCCESS 1
#define LOG_TYPE_ERROR   2

typedef char StringName[MAX_NAME_LENGTH];
typedef char StringUsername[MAX_USERNAME_LENGTH];
typedef char StringPassword[MAX_PASSWORD_LENGTH];

/* Union holds either a sequential event ID or an HTTP-style error code */
typedef union {
    int eventId;
    int errorCode;
} LogDetail;

/* Tagged structure ensures only the active union field is read */
typedef struct {
    int logType;
    LogDetail detail;
    char description[48];
} AccessLogEntry;

typedef struct {
    int strengthScore;
    int revisionCount;
    char ratingCode; /* 'S' = Strong, 'M' = Medium, 'W' = Weak */
} SecurityMeta;

typedef struct {
    StringName accountName;
    StringUsername username;
    StringPassword encPassword; /* Caesar-encrypted password */
    SecurityMeta meta;
} Credential;

typedef struct {
    int totalCredentials;
    int strongCount;
    int mediumCount;
    int weakCount;
    int duplicatePairs;
    float averageScore;
    int totalLogs;
    int failedLogins;
} AuditReport;

void clearInputBuffer(void);
int readIntInRange(int minVal, int maxVal);
void encryptCaesar(const char *plain, char *cipher);
void decryptCaesar(const char *cipher, char *plain);
void recordLog(AccessLogEntry *logs, int *logCount, int logType, int code, const char *desc);
void viewAccessLogs(const AccessLogEntry *logs, int logCount);
int authenticateUser(AccessLogEntry *logs, int *logCount);
int calculatePasswordStrength(const char *password);
char getRatingCode(int score);
void addCredential(Credential *vault, int *count, AccessLogEntry *logs, int *logCount);
void viewCredentials(const Credential *vault, int count);
void updateCredential(Credential *vault, int count, AccessLogEntry *logs, int *logCount);
void deleteCredential(Credential *vault, int *count, AccessLogEntry *logs, int *logCount);
int findDuplicatePasswords(const Credential *vault, int count);
void generateAuditReport(const Credential *vault, int count,
                         const AccessLogEntry *logs, int logCount,
                         AuditReport *report);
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

/* Shift printable ASCII characters (33..126) modulo 94 */
void encryptCaesar(const char *plain, char *cipher) {
    int i = 0;
    while (plain[i] != '\0') {
        if (plain[i] >= 33 && plain[i] <= 126) {
            cipher[i] = (char)(33 + ((plain[i] - 33 + CAESAR_SHIFT) % 94));
        } else {
            cipher[i] = plain[i];
        }
        i++;
    }
    cipher[i] = '\0';
}

void decryptCaesar(const char *cipher, char *plain) {
    int i = 0;
    while (cipher[i] != '\0') {
        if (cipher[i] >= 33 && cipher[i] <= 126) {
            plain[i] = (char)(33 + ((cipher[i] - 33 - CAESAR_SHIFT + 94) % 94));
        } else {
            plain[i] = cipher[i];
        }
        i++;
    }
    plain[i] = '\0';
}

/* Append a tagged union log record using pointer arithmetic */
void recordLog(AccessLogEntry *logs, int *logCount, int logType, int code, const char *desc) {
    AccessLogEntry *entry = NULL;

    if (*logCount >= MAX_ACCESS_LOGS) {
        return;
    }

    entry = logs + (*logCount);
    entry->logType = logType;
    if (logType == LOG_TYPE_SUCCESS) {
        entry->detail.eventId = code;
    } else {
        entry->detail.errorCode = code;
    }
    strncpy(entry->description, desc, sizeof(entry->description) - 1);
    entry->description[sizeof(entry->description) - 1] = '\0';
    (*logCount)++;
}

void viewAccessLogs(const AccessLogEntry *logs, int logCount) {
    const AccessLogEntry *ptr = logs;
    int i = 0;

    printf("\n=== Session Access Log (%d entries) ===\n", logCount);
    if (logCount == 0) {
        printf("No access events recorded.\n");
        return;
    }

    for (i = 0; i < logCount; i++, ptr++) {
        if (ptr->logType == LOG_TYPE_SUCCESS) {
            printf("  %2d. [OK | Event #%d]   %s\n", i + 1, ptr->detail.eventId, ptr->description);
        } else {
            printf("  %2d. [ERR | Code %d]  %s\n", i + 1, ptr->detail.errorCode, ptr->description);
        }
    }
}

int authenticateUser(AccessLogEntry *logs, int *logCount) {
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
            recordLog(logs, logCount, LOG_TYPE_SUCCESS, *logCount + 1, "Master login succeeded");
            return 1;
        }

        attemptCount++;
        if (attemptCount < MAX_LOGIN_ATTEMPTS) {
            recordLog(logs, logCount, LOG_TYPE_ERROR, 401, "Incorrect master password");
            printf("Incorrect password. %d attempt(s) remaining.\n\n",
                   MAX_LOGIN_ATTEMPTS - attemptCount);
        } else {
            recordLog(logs, logCount, LOG_TYPE_ERROR, 423, "Account locked - max attempts");
            printf("ACCOUNT LOCKED! Maximum login attempts exceeded.\n");
            return 0;
        }
    }

    return 0;
}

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

void addCredential(Credential *vault, int *count, AccessLogEntry *logs, int *logCount) {
    Credential *current = NULL;
    StringPassword plainPass;

    if (*count >= MAX_CREDENTIALS) {
        printf("\nVault is full! Cannot store more than %d credentials.\n", MAX_CREDENTIALS);
        recordLog(logs, logCount, LOG_TYPE_ERROR, 507, "Add failed - vault full");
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
    scanf("%29s", plainPass);
    clearInputBuffer();

    current->meta.strengthScore = calculatePasswordStrength(plainPass);
    current->meta.ratingCode = getRatingCode(current->meta.strengthScore);
    current->meta.revisionCount = 1;
    encryptCaesar(plainPass, current->encPassword);

    (*count)++;
    recordLog(logs, logCount, LOG_TYPE_SUCCESS, *logCount + 1, "Added encrypted credential");

    printf("Credential '%s' encrypted & stored! Strength: %d/100 [%c]\n",
           current->accountName, current->meta.strengthScore, current->meta.ratingCode);
}

void viewCredentials(const Credential *vault, int count) {
    const Credential *ptr = vault;
    StringPassword plainPass;
    int i = 0;

    printf("\n=== Stored Credentials (%d/%d) ===\n", count, MAX_CREDENTIALS);
    if (count == 0) {
        printf("No credentials stored yet.\n");
        return;
    }

    for (i = 0; i < count; i++, ptr++) {
        decryptCaesar(ptr->encPassword, plainPass);
        printf("\nCredential #%d:\n", i + 1);
        printf("  Account Name: %s\n", ptr->accountName);
        printf("  Username:     %s\n", ptr->username);
        printf("  Password:     %s (Cipher: %s)\n", plainPass, ptr->encPassword);
        printf("  Strength:     %d/100 [%c] (Rev %d)\n",
               ptr->meta.strengthScore, ptr->meta.ratingCode, ptr->meta.revisionCount);
    }
}

void updateCredential(Credential *vault, int count, AccessLogEntry *logs, int *logCount) {
    int idx = 0;
    Credential *target = NULL;
    StringPassword plainPass;

    if (count == 0) {
        printf("\nNo credentials stored to update.\n");
        return;
    }

    viewCredentials(vault, count);
    printf("\nSelect credential number to update (1-%d): ", count);
    idx = readIntInRange(1, count) - 1;
    target = vault + idx;

    printf("Updating '%s':\n", target->accountName);
    printf("Enter new username (no spaces): ");
    scanf("%29s", target->username);
    clearInputBuffer();

    printf("Enter new password (no spaces): ");
    scanf("%29s", plainPass);
    clearInputBuffer();

    target->meta.strengthScore = calculatePasswordStrength(plainPass);
    target->meta.ratingCode = getRatingCode(target->meta.strengthScore);
    target->meta.revisionCount++;
    encryptCaesar(plainPass, target->encPassword);

    recordLog(logs, logCount, LOG_TYPE_SUCCESS, *logCount + 1, "Updated credential");
    printf("Credential '%s' updated! Strength: %d/100 [%c]\n",
           target->accountName, target->meta.strengthScore, target->meta.ratingCode);
}

void deleteCredential(Credential *vault, int *count, AccessLogEntry *logs, int *logCount) {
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

    recordLog(logs, logCount, LOG_TYPE_SUCCESS, *logCount + 1, "Deleted credential");
    printf("Credential '%s' deleted successfully!\n", deletedName);
}

int findDuplicatePasswords(const Credential *vault, int count) {
    int duplicateCount = 0;
    int i = 0, j = 0;

    printf("\n=== Duplicate Password Detection ===\n");
    for (i = 0; i < count; i++) {
        for (j = i + 1; j < count; j++) {
            if (strcmp((vault + i)->encPassword, (vault + j)->encPassword) == 0) {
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

/* Aggregate vault strength, duplicates, and failed-login counts into report */
void generateAuditReport(const Credential *vault, int count,
                         const AccessLogEntry *logs, int logCount,
                         AuditReport *report) {
    int i = 0, j = 0;
    int totalScore = 0;

    report->totalCredentials = count;
    report->strongCount = 0;
    report->mediumCount = 0;
    report->weakCount = 0;
    report->duplicatePairs = 0;
    report->averageScore = 0.0f;
    report->totalLogs = logCount;
    report->failedLogins = 0;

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
            if (strcmp(c->encPassword, (vault + j)->encPassword) == 0) {
                report->duplicatePairs++;
            }
        }
    }

    if (count > 0) {
        report->averageScore = (float)totalScore / (float)count;
    }

    for (i = 0; i < logCount; i++) {
        if ((logs + i)->logType == LOG_TYPE_ERROR && (logs + i)->detail.errorCode == 401) {
            report->failedLogins++;
        }
    }
}

void displayAuditReport(const AuditReport *report) {
    printf("\n================ Security Audit Report ================\n");
    printf("Total Credentials:     %d\n", report->totalCredentials);
    printf("Strong Passwords:      %d\n", report->strongCount);
    printf("Medium Passwords:      %d\n", report->mediumCount);
    printf("Weak Passwords:        %d\n", report->weakCount);
    printf("Duplicate Pairs:       %d\n", report->duplicatePairs);
    printf("Average Strength:      %.1f/100\n", report->averageScore);
    printf("Session Access Logs:   %d (Failed logins: %d)\n",
           report->totalLogs, report->failedLogins);
    printf("=======================================================\n");
}

int main(void) {
    Credential vault[MAX_CREDENTIALS];
    AccessLogEntry accessLogs[MAX_ACCESS_LOGS];
    int credentialCount = 0;
    int logCount = 0;
    AuditReport auditReport;
    int choice = 0;
    int running = 1;

    printf("===================== %s ======================\n", VERSION);
    printf("Module 5.2: Pointers, Nested Structs, Tagged Unions & Cipher\n\n");

    if (authenticateUser(accessLogs, &logCount) == 0) {
        return 1;
    }

    while (running == 1) {
        printf("\n=== SecureVault Main Menu ===\n");
        printf("1. Add Account Credential\n");
        printf("2. View All Stored Credentials\n");
        printf("3. Update Credential\n");
        printf("4. Delete Credential\n");
        printf("5. Check Password Strength\n");
        printf("6. Check for Duplicate Passwords\n");
        printf("7. Generate Audit Report\n");
        printf("8. View Session Access Log\n");
        printf("9. Exit\n");
        printf("Enter your choice (1-9): ");
        choice = readIntInRange(1, 9);

        switch (choice) {
            case 1: addCredential(vault, &credentialCount, accessLogs, &logCount); break;
            case 2:
                viewCredentials(vault, credentialCount);
                recordLog(accessLogs, &logCount, LOG_TYPE_SUCCESS, logCount + 1, "Viewed vault credentials");
                break;
            case 3: updateCredential(vault, credentialCount, accessLogs, &logCount); break;
            case 4: deleteCredential(vault, &credentialCount, accessLogs, &logCount); break;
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
                generateAuditReport(vault, credentialCount, accessLogs, logCount, &auditReport);
                displayAuditReport(&auditReport);
                recordLog(accessLogs, &logCount, LOG_TYPE_SUCCESS, logCount + 1, "Generated audit report");
                break;
            case 8: viewAccessLogs(accessLogs, logCount); break;
            case 9:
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
