/*
 * SecureVault v3.1 - Module 3: Global Scope vs Local Scope
 * Extends v3.0 by storing session counters and credential state in global
 * variables while keeping temporary working values in local scope.
 */

#include <stdio.h>

#define VERSION "SecureVault v3.1"
#define MAX_LOGIN_ATTEMPTS 3
#define MASTER_PASSWORD_CODE 123456
#define MIN_PASSWORD_LENGTH 6
#define STRONG_PASSWORD_SCORE 70
#define MEDIUM_PASSWORD_SCORE 40
#define MAX_SCORE 100

/* Global session state shared across functions */
int g_loginStatus = 0;
int g_failedAttempts = 0;
int g_totalOperations = 0;
int g_accountID = 0;
char g_accountLabel = ' ';
int g_passwordCode = 0;
int g_lastStrengthScore = 0;

void clearInputBuffer(void);
int readIntInRange(int minVal, int maxVal);
int authenticateUser(void);
int showMenu(void);
void enterAccountCredential(void);
void viewStoredCredential(void);
void updatePasswordCode(void);
void deleteStoredCredential(void);
int calculateStrengthScore(int length, int hasUpper, int hasLower, int hasDigit, int hasSpecial);
void checkPasswordStrength(void);
void showSessionScopeSummary(void);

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

/* Authenticate user and record failures in the global counter */
int authenticateUser(void) {
    int masterCode = 0;
    int localAttempt = 0;

    printf("=== Master Code Authentication ===\n");

    while (localAttempt < MAX_LOGIN_ATTEMPTS && g_loginStatus == 0) {
        printf("Attempt %d of %d\n", localAttempt + 1, MAX_LOGIN_ATTEMPTS);
        printf("Enter your master code (numeric): ");

        if (scanf("%d", &masterCode) != 1) {
            clearInputBuffer();
            printf("Invalid input! Please enter numbers only.\n\n");
            localAttempt++;
            g_failedAttempts++;
            if (localAttempt >= MAX_LOGIN_ATTEMPTS) {
                printf("ACCOUNT LOCKED! Maximum login attempts exceeded.\n");
                return 0;
            }
            printf("%d attempt(s) remaining.\n\n", MAX_LOGIN_ATTEMPTS - localAttempt);
            continue;
        }

        if (masterCode == MASTER_PASSWORD_CODE) {
            g_loginStatus = 1;
            printf("Authentication successful!\n\n");
        } else {
            localAttempt++;
            g_failedAttempts++;
            if (localAttempt < MAX_LOGIN_ATTEMPTS) {
                printf("Incorrect code. %d attempt(s) remaining.\n\n",
                       MAX_LOGIN_ATTEMPTS - localAttempt);
            } else {
                printf("ACCOUNT LOCKED! Maximum login attempts exceeded.\n");
                return 0;
            }
        }
    }

    return g_loginStatus;
}

int showMenu(void) {
    int choice = 0;
    printf("\n=== SecureVault Main Menu ===\n");
    printf("1. Enter Account Credential\n");
    printf("2. Check Password Strength\n");
    printf("3. View Stored Credential\n");
    printf("4. Update Password Code\n");
    printf("5. Delete Stored Credential\n");
    printf("6. View Session Scope & Access Log Summary\n");
    printf("7. Exit\n");
    printf("Enter your choice (1-7): ");
    choice = readIntInRange(1, 7);
    return choice;
}

void enterAccountCredential(void) {
    char localLabel = ' ';
    int validLabel = 0;

    printf("\n=== Account Entry ===\n");
    printf("Enter account ID (1=Gmail, 2=Facebook, 3=Twitter): ");
    g_accountID = readIntInRange(1, 3);

    do {
        printf("Enter account label (G/F/T): ");
        if (scanf(" %c", &localLabel) == 1 &&
            (localLabel == 'G' || localLabel == 'g' ||
             localLabel == 'F' || localLabel == 'f' ||
             localLabel == 'T' || localLabel == 't')) {
            validLabel = 1;
        } else {
            printf("Invalid label. Please enter G, F, or T.\n");
        }
        clearInputBuffer();
    } while (validLabel == 0);
    g_accountLabel = localLabel;

    printf("Enter password code (1-999999999): ");
    g_passwordCode = readIntInRange(1, 999999999);

    g_totalOperations++;
    printf("Credential stored successfully!\n");
}

void viewStoredCredential(void) {
    printf("\n=== Stored Credential ===\n");
    if (g_accountID == 0) {
        printf("No credential stored yet.\n");
    } else {
        printf("Account ID:    %d\n", g_accountID);
        printf("Account Label: %c\n", g_accountLabel);
        printf("Password Code: %d\n", g_passwordCode);
    }
    g_totalOperations++;
}

void updatePasswordCode(void) {
    printf("\n=== Update Password Code ===\n");
    if (g_accountID == 0) {
        printf("No credential stored yet. Add one first.\n");
        return;
    }
    printf("Enter new password code (1-999999999): ");
    g_passwordCode = readIntInRange(1, 999999999);
    g_totalOperations++;
    printf("Password code updated successfully!\n");
}

void deleteStoredCredential(void) {
    printf("\n=== Delete Stored Credential ===\n");
    if (g_accountID == 0) {
        printf("No credential stored to delete.\n");
        return;
    }
    g_accountID = 0;
    g_accountLabel = ' ';
    g_passwordCode = 0;
    g_totalOperations++;
    printf("Credential deleted successfully!\n");
}

int calculateStrengthScore(int length, int hasUpper, int hasLower, int hasDigit, int hasSpecial) {
    int localScore = 0;

    if (length >= 8) localScore += 30;
    else if (length >= MIN_PASSWORD_LENGTH) localScore += 15;

    if (hasUpper == 1 && hasLower == 1) localScore += 25;
    else if (hasUpper == 1 || hasLower == 1) localScore += 10;

    if (hasDigit == 1) localScore += 20;
    if (hasSpecial == 1) localScore += 25;

    return localScore;
}

void checkPasswordStrength(void) {
    int passwordLength = 0;
    int hasUpper = 0, hasLower = 0, hasDigit = 0, hasSpecial = 0;
    int score = 0;
    float percentage = 0.0f;

    printf("\n=== Password Strength Audit ===\n");
    printf("Enter password length (1-64): ");
    passwordLength = readIntInRange(1, 64);
    printf("Contains uppercase? (1=Yes, 0=No): ");
    hasUpper = readIntInRange(0, 1);
    printf("Contains lowercase? (1=Yes, 0=No): ");
    hasLower = readIntInRange(0, 1);
    printf("Contains digit? (1=Yes, 0=No): ");
    hasDigit = readIntInRange(0, 1);
    printf("Contains special character? (1=Yes, 0=No): ");
    hasSpecial = readIntInRange(0, 1);

    score = calculateStrengthScore(passwordLength, hasUpper, hasLower, hasDigit, hasSpecial);
    g_lastStrengthScore = score;
    g_totalOperations++;

    percentage = ((float)score / (float)MAX_SCORE) * 100.0f;
    if (score >= STRONG_PASSWORD_SCORE) {
        printf("\nPassword Strength: STRONG (%d/100, %.1f%%)\n", score, percentage);
    } else if (score >= MEDIUM_PASSWORD_SCORE) {
        printf("\nPassword Strength: MEDIUM (%d/100, %.1f%%)\n", score, percentage);
    } else {
        printf("\nPassword Strength: WEAK (%d/100, %.1f%%)\n", score, percentage);
    }
}

/* Contrast persistent global counters against a reset local variable */
void showSessionScopeSummary(void) {
    int localCounter = 1;

    printf("\n=== Session Scope & Access Log Summary ===\n");
    printf("[Global Scope - persists across function calls]\n");
    printf("  Login Status:          %d (1=Authenticated)\n", g_loginStatus);
    printf("  Failed Login Attempts: %d\n", g_failedAttempts);
    printf("  Total Vault Actions:   %d\n", g_totalOperations);
    printf("  Credential Stored:     %s\n", (g_accountID != 0) ? "Yes" : "No");
    printf("  Last Strength Score:   %d/100\n", g_lastStrengthScore);
    printf("[Local Scope - recreated on every call]\n");
    printf("  localCounter:          %d\n", localCounter);
}

int main(void) {
    int choice = 0;
    int running = 1;

    printf("===================== %s ======================\n", VERSION);
    printf("Module 3.1: Global Scope vs Local Scope\n\n");

    if (authenticateUser() == 0) {
        return 1;
    }

    while (running == 1) {
        choice = showMenu();

        switch (choice) {
            case 1: enterAccountCredential(); break;
            case 2: checkPasswordStrength(); break;
            case 3: viewStoredCredential(); break;
            case 4: updatePasswordCode(); break;
            case 5: deleteStoredCredential(); break;
            case 6: showSessionScopeSummary(); break;
            case 7:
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
