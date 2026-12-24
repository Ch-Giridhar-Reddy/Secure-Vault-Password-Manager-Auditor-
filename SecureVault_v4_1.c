/*
 * SecureVault v4.1 - Module 4: String Manipulation Functions (<string.h>)
 * Extends v4.0 using strlen, strcmp, strcpy, and strcat for automatic
 * password strength scoring, account search, and duplicate detection.
 */

#include <stdio.h>
#include <string.h>

#define VERSION "SecureVault v4.1"
#define MAX_LOGIN_ATTEMPTS 3
#define MASTER_PASSWORD "Vault@123"
#define MAX_ACCOUNTS 10
#define MAX_NAME_LENGTH 30
#define MAX_USERNAME_LENGTH 30
#define MAX_PASSWORD_LENGTH 30
#define MIN_PASSWORD_LENGTH 6
#define STRONG_PASSWORD_SCORE 70
#define MEDIUM_PASSWORD_SCORE 40

void clearInputBuffer(void);
int readIntInRange(int minVal, int maxVal);
int authenticateUser(void);
int calculatePasswordStrength(const char password[]);
void printStrengthDetails(const char password[], int score);
void formatAccountLabel(const char accountName[], const char username[], char output[]);
int addAccount(char accountNames[][MAX_NAME_LENGTH],
               char usernames[][MAX_USERNAME_LENGTH],
               char passwords[][MAX_PASSWORD_LENGTH],
               int strengthScores[],
               int count);
void viewAccounts(char accountNames[][MAX_NAME_LENGTH],
                  char usernames[][MAX_USERNAME_LENGTH],
                  char passwords[][MAX_PASSWORD_LENGTH],
                  int strengthScores[],
                  int count);
void searchAccount(char accountNames[][MAX_NAME_LENGTH],
                   char usernames[][MAX_USERNAME_LENGTH],
                   char passwords[][MAX_PASSWORD_LENGTH],
                   int strengthScores[],
                   int count);
int findDuplicatePasswords(char accountNames[][MAX_NAME_LENGTH],
                           char passwords[][MAX_PASSWORD_LENGTH],
                           int count);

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
    char inputPassword[MAX_PASSWORD_LENGTH];
    int attemptCount = 0;
    int loginSuccessful = 0;

    printf("=== Master Password Authentication ===\n");
    printf("(Demo master password: %s)\n\n", MASTER_PASSWORD);

    while (attemptCount < MAX_LOGIN_ATTEMPTS && loginSuccessful == 0) {
        printf("Attempt %d of %d\n", attemptCount + 1, MAX_LOGIN_ATTEMPTS);
        printf("Enter master password: ");
        if (scanf("%29s", inputPassword) != 1) {
            clearInputBuffer();
            return 0;
        }
        clearInputBuffer();

        if (strcmp(inputPassword, MASTER_PASSWORD) == 0) {
            printf("Authentication successful!\n\n");
            loginSuccessful = 1;
        } else {
            attemptCount++;
            if (attemptCount < MAX_LOGIN_ATTEMPTS) {
                printf("Incorrect password. %d attempt(s) remaining.\n\n",
                       MAX_LOGIN_ATTEMPTS - attemptCount);
            } else {
                printf("ACCOUNT LOCKED! Maximum login attempts exceeded.\n");
                return 0;
            }
        }
    }

    return loginSuccessful;
}

/* Evaluate password character-by-character and return score (0-100) */
int calculatePasswordStrength(const char password[]) {
    int length = (int)strlen(password);
    int hasUpper = 0, hasLower = 0, hasDigit = 0, hasSpecial = 0;
    int strengthScore = 0;
    int i = 0;

    for (i = 0; i < length; i++) {
        char ch = password[i];
        if (ch >= 'A' && ch <= 'Z') hasUpper = 1;
        else if (ch >= 'a' && ch <= 'z') hasLower = 1;
        else if (ch >= '0' && ch <= '9') hasDigit = 1;
        else hasSpecial = 1;
    }

    if (length >= 8) strengthScore += 30;
    else if (length >= MIN_PASSWORD_LENGTH) strengthScore += 15;

    if (hasUpper == 1 && hasLower == 1) strengthScore += 25;
    else if (hasUpper == 1 || hasLower == 1) strengthScore += 10;

    if (hasDigit == 1) strengthScore += 20;
    if (hasSpecial == 1) strengthScore += 25;

    return strengthScore;
}

void printStrengthDetails(const char password[], int score) {
    printf("\n=== Password Strength Audit ===\n");
    printf("Password: %s\n", password);
    printf("Length:   %d characters\n", (int)strlen(password));

    if (score >= STRONG_PASSWORD_SCORE) {
        printf("Rating:   STRONG (%d/100)\n", score);
    } else if (score >= MEDIUM_PASSWORD_SCORE) {
        printf("Rating:   MEDIUM (%d/100)\n", score);
    } else {
        printf("Rating:   WEAK (%d/100)\n", score);
    }
}

/* Build a combined "Account (username)" display label using strcpy/strcat */
void formatAccountLabel(const char accountName[], const char username[], char output[]) {
    strcpy(output, accountName);
    strcat(output, " (");
    strcat(output, username);
    strcat(output, ")");
}

int addAccount(char accountNames[][MAX_NAME_LENGTH],
               char usernames[][MAX_USERNAME_LENGTH],
               char passwords[][MAX_PASSWORD_LENGTH],
               int strengthScores[],
               int count) {
    if (count >= MAX_ACCOUNTS) {
        printf("\nVault is full! Cannot store more than %d accounts.\n", MAX_ACCOUNTS);
        return count;
    }

    printf("\n=== Add New Account ===\n");
    printf("Enter account name (no spaces, e.g., Gmail): ");
    scanf("%29s", accountNames[count]);
    clearInputBuffer();

    printf("Enter username (no spaces, e.g., user@gmail.com): ");
    scanf("%29s", usernames[count]);
    clearInputBuffer();

    printf("Enter password (no spaces): ");
    scanf("%29s", passwords[count]);
    clearInputBuffer();

    strengthScores[count] = calculatePasswordStrength(passwords[count]);
    printf("Account '%s' stored! Strength: %d/100\n",
           accountNames[count], strengthScores[count]);

    return count + 1;
}

void viewAccounts(char accountNames[][MAX_NAME_LENGTH],
                  char usernames[][MAX_USERNAME_LENGTH],
                  char passwords[][MAX_PASSWORD_LENGTH],
                  int strengthScores[],
                  int count) {
    int i = 0;
    char label[MAX_NAME_LENGTH + MAX_USERNAME_LENGTH + 5];

    printf("\n=== Stored Accounts (%d/%d) ===\n", count, MAX_ACCOUNTS);
    if (count == 0) {
        printf("No accounts stored yet.\n");
        return;
    }

    for (i = 0; i < count; i++) {
        formatAccountLabel(accountNames[i], usernames[i], label);
        printf("\nAccount %d: %s\n", i + 1, label);
        printf("  Password: %s\n", passwords[i]);
        printf("  Strength: %d/100 (%s)\n",
               strengthScores[i],
               (strengthScores[i] >= STRONG_PASSWORD_SCORE) ? "STRONG" :
               (strengthScores[i] >= MEDIUM_PASSWORD_SCORE) ? "MEDIUM" : "WEAK");
    }
}

/* Search stored accounts for an exact name match using strcmp */
void searchAccount(char accountNames[][MAX_NAME_LENGTH],
                   char usernames[][MAX_USERNAME_LENGTH],
                   char passwords[][MAX_PASSWORD_LENGTH],
                   int strengthScores[],
                   int count) {
    char query[MAX_NAME_LENGTH];
    int found = 0;
    int i = 0;

    if (count == 0) {
        printf("\nNo accounts stored to search.\n");
        return;
    }

    printf("\nEnter exact account name to search: ");
    scanf("%29s", query);
    clearInputBuffer();

    for (i = 0; i < count; i++) {
        if (strcmp(accountNames[i], query) == 0) {
            printf("\nMatch found at #%d:\n", i + 1);
            printf("  Account Name: %s\n", accountNames[i]);
            printf("  Username:     %s\n", usernames[i]);
            printf("  Password:     %s\n", passwords[i]);
            printf("  Strength:     %d/100\n", strengthScores[i]);
            found = 1;
        }
    }

    if (found == 0) {
        printf("No account named '%s' found.\n", query);
    }
}

/* Compare every unique pair (i, j) to flag reused passwords */
int findDuplicatePasswords(char accountNames[][MAX_NAME_LENGTH],
                           char passwords[][MAX_PASSWORD_LENGTH],
                           int count) {
    int duplicateCount = 0;
    int i = 0, j = 0;

    printf("\n=== Duplicate Password Detection ===\n");
    for (i = 0; i < count; i++) {
        for (j = i + 1; j < count; j++) {
            if (strcmp(passwords[i], passwords[j]) == 0) {
                printf("DUPLICATE: '%s' (#%d) and '%s' (#%d) share the same password!\n",
                       accountNames[i], i + 1, accountNames[j], j + 1);
                duplicateCount++;
            }
        }
    }

    if (duplicateCount == 0) {
        printf("No duplicate passwords found. Good!\n");
    }

    return duplicateCount;
}

int main(void) {
    char accountNames[MAX_ACCOUNTS][MAX_NAME_LENGTH];
    char usernames[MAX_ACCOUNTS][MAX_USERNAME_LENGTH];
    char passwords[MAX_ACCOUNTS][MAX_PASSWORD_LENGTH];
    int strengthScores[MAX_ACCOUNTS];
    int accountCount = 0;
    int choice = 0;
    int running = 1;
    char testPassword[MAX_PASSWORD_LENGTH];

    printf("===================== %s ======================\n", VERSION);
    printf("Module 4.1: String Manipulation Functions (<string.h>)\n\n");

    if (authenticateUser() == 0) {
        return 1;
    }

    while (running == 1) {
        printf("\n=== SecureVault Main Menu ===\n");
        printf("1. Add Account Credential\n");
        printf("2. Check Password Strength\n");
        printf("3. View All Stored Accounts\n");
        printf("4. Search Account by Name\n");
        printf("5. Check for Duplicate Passwords\n");
        printf("6. Exit\n");
        printf("Enter your choice (1-6): ");
        choice = readIntInRange(1, 6);

        switch (choice) {
            case 1:
                accountCount = addAccount(accountNames, usernames, passwords,
                                          strengthScores, accountCount);
                break;
            case 2:
                printf("\nEnter password to check strength: ");
                scanf("%29s", testPassword);
                clearInputBuffer();
                printStrengthDetails(testPassword, calculatePasswordStrength(testPassword));
                break;
            case 3:
                viewAccounts(accountNames, usernames, passwords,
                             strengthScores, accountCount);
                break;
            case 4:
                searchAccount(accountNames, usernames, passwords,
                              strengthScores, accountCount);
                break;
            case 5:
                if (accountCount == 0) {
                    printf("\nNo accounts stored to check.\n");
                } else {
                    findDuplicatePasswords(accountNames, passwords, accountCount);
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
