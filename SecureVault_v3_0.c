/*
 * SecureVault v3.0 - Module 3: Functions & Modular Programming
 * Refactors v2.2 into reusable user-defined functions communicating
 * strictly via pass-by-value parameters and return values (no pointers).
 */

#include <stdio.h>

#define VERSION "SecureVault v3.0"
#define MAX_LOGIN_ATTEMPTS 3
#define MASTER_PASSWORD_CODE 123456
#define MIN_PASSWORD_LENGTH 6
#define STRONG_PASSWORD_SCORE 70
#define MEDIUM_PASSWORD_SCORE 40
#define MAX_SCORE 100

void clearInputBuffer(void);
int readIntInRange(int minVal, int maxVal);
int authenticateUser(void);
int showMenu(void);
int inputAccountID(void);
char inputAccountLabel(void);
int inputPasswordCode(void);
void viewStoredCredential(int accountID, char accountLabel, int passwordCode);
int calculateStrengthScore(int length, int hasUpper, int hasLower, int hasDigit, int hasSpecial);
void displayStrengthResult(int strengthScore);
void checkPasswordStrength(void);

/* Discard remaining characters on stdin up to the next newline */
void clearInputBuffer(void) {
    int ch = 0;
    while ((ch = getchar()) != '\n' && ch != EOF) { }
}

/* Repeatedly prompt until an integer inside [minVal, maxVal] is entered */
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

/* Returns 1 on valid master code within 3 attempts, 0 if locked out */
int authenticateUser(void) {
    int masterCode = 0;
    int attemptCount = 0;
    int loginSuccessful = 0;

    printf("=== Master Code Authentication ===\n");

    while (attemptCount < MAX_LOGIN_ATTEMPTS && loginSuccessful == 0) {
        printf("Attempt %d of %d\n", attemptCount + 1, MAX_LOGIN_ATTEMPTS);
        printf("Enter your master code (numeric): ");

        if (scanf("%d", &masterCode) != 1) {
            clearInputBuffer();
            printf("Invalid input! Please enter numbers only.\n\n");
            attemptCount++;
            if (attemptCount >= MAX_LOGIN_ATTEMPTS) {
                printf("ACCOUNT LOCKED! Maximum login attempts exceeded.\n");
                return 0;
            }
            printf("%d attempt(s) remaining.\n\n", MAX_LOGIN_ATTEMPTS - attemptCount);
            continue;
        }

        if (masterCode == MASTER_PASSWORD_CODE) {
            printf("Authentication successful!\n\n");
            loginSuccessful = 1;
        } else {
            attemptCount++;
            if (attemptCount < MAX_LOGIN_ATTEMPTS) {
                printf("Incorrect code. %d attempt(s) remaining.\n\n",
                       MAX_LOGIN_ATTEMPTS - attemptCount);
            } else {
                printf("ACCOUNT LOCKED! Maximum login attempts exceeded.\n");
                return 0;
            }
        }
    }

    return loginSuccessful;
}

/* Display main menu and return validated option (1-6) */
int showMenu(void) {
    printf("\n=== SecureVault Main Menu ===\n");
    printf("1. Enter Account Credential\n");
    printf("2. Check Password Strength\n");
    printf("3. View Stored Credential\n");
    printf("4. Update Password Code\n");
    printf("5. Delete Stored Credential\n");
    printf("6. Exit\n");
    printf("Enter your choice (1-6): ");
    return readIntInRange(1, 6);
}

int inputAccountID(void) {
    printf("Enter account ID (1=Gmail, 2=Facebook, 3=Twitter): ");
    return readIntInRange(1, 3);
}

char inputAccountLabel(void) {
    char label = ' ';
    int valid = 0;

    do {
        printf("Enter account label (G/F/T): ");
        if (scanf(" %c", &label) == 1 &&
            (label == 'G' || label == 'g' ||
             label == 'F' || label == 'f' ||
             label == 'T' || label == 't')) {
            valid = 1;
        } else {
            printf("Invalid label. Please enter G, F, or T.\n");
        }
        clearInputBuffer();
    } while (valid == 0);

    return label;
}

int inputPasswordCode(void) {
    printf("Enter password code (1-999999999): ");
    return readIntInRange(1, 999999999);
}

void viewStoredCredential(int accountID, char accountLabel, int passwordCode) {
    printf("\n=== Stored Credential ===\n");
    if (accountID == 0) {
        printf("No credential stored yet.\n");
    } else {
        printf("Account ID:    %d\n", accountID);
        printf("Account Label: %c\n", accountLabel);
        printf("Password Code: %d\n", passwordCode);
    }
}

/* Compute password strength score (0-100) from length and character flags */
int calculateStrengthScore(int length, int hasUpper, int hasLower, int hasDigit, int hasSpecial) {
    int score = 0;

    if (length >= 8) score += 30;
    else if (length >= MIN_PASSWORD_LENGTH) score += 15;

    if (hasUpper == 1 && hasLower == 1) score += 25;
    else if (hasUpper == 1 || hasLower == 1) score += 10;

    if (hasDigit == 1) score += 20;
    if (hasSpecial == 1) score += 25;

    return score;
}

/* Print rating label, percentage, and 10-slot visual meter */
void displayStrengthResult(int strengthScore) {
    float strengthPercentage = ((float)strengthScore / (float)MAX_SCORE) * 100.0f;
    int barUnits = strengthScore / 10;
    int i = 0;

    if (strengthScore >= STRONG_PASSWORD_SCORE) {
        printf("\nPassword Strength: STRONG\n");
    } else if (strengthScore >= MEDIUM_PASSWORD_SCORE) {
        printf("\nPassword Strength: MEDIUM\n");
    } else {
        printf("\nPassword Strength: WEAK\n");
    }

    printf("Score: %d/%d (%.1f%%)\n", strengthScore, MAX_SCORE, strengthPercentage);
    printf("Meter: [");
    for (i = 0; i < 10; i++) {
        printf("%c", (i < barUnits) ? '#' : '-');
    }
    printf("]\n");
}

void checkPasswordStrength(void) {
    int passwordLength = 0;
    int hasUpper = 0, hasLower = 0, hasDigit = 0, hasSpecial = 0;
    int score = 0;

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
    displayStrengthResult(score);
}

int main(void) {
    int loginSuccessful = 0;
    int choice = 0;
    int accountID = 0;
    char accountLabel = ' ';
    int passwordCode = 0;
    int running = 1;

    printf("===================== %s ======================\n", VERSION);
    printf("Module 3.0: Functions & Modular Programming\n\n");

    loginSuccessful = authenticateUser();
    if (loginSuccessful == 0) {
        return 1;
    }

    while (running == 1) {
        choice = showMenu();

        switch (choice) {
            case 1:
                printf("\n=== Account Entry ===\n");
                accountID = inputAccountID();
                accountLabel = inputAccountLabel();
                passwordCode = inputPasswordCode();
                printf("Credential stored successfully!\n");
                break;

            case 2:
                checkPasswordStrength();
                break;

            case 3:
                viewStoredCredential(accountID, accountLabel, passwordCode);
                break;

            case 4:
                if (accountID == 0) {
                    printf("\nNo credential stored yet. Add one first.\n");
                } else {
                    printf("\n=== Update Password Code ===\n");
                    passwordCode = inputPasswordCode();
                    printf("Password code updated successfully!\n");
                }
                break;

            case 5:
                if (accountID == 0) {
                    printf("\nNo credential stored to delete.\n");
                } else {
                    accountID = 0;
                    accountLabel = ' ';
                    passwordCode = 0;
                    printf("\nCredential deleted successfully!\n");
                }
                break;

            case 6:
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
