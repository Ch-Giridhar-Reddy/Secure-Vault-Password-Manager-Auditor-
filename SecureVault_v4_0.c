/*
 * SecureVault v4.0 - Module 4: 1D/2D Arrays and Basic C Strings
 * Replaces numeric placeholders with 2D char arrays and a string master
 * password, using manual '\0'-terminated loops without <string.h>.
 */

#include <stdio.h>

#define VERSION "SecureVault v4.0"
#define MAX_LOGIN_ATTEMPTS 3
#define MASTER_PASSWORD "Vault@123"
#define MAX_ACCOUNTS 10
#define MAX_NAME_LENGTH 30
#define MAX_USERNAME_LENGTH 30
#define MAX_PASSWORD_LENGTH 30

void clearInputBuffer(void);
int readIntInRange(int minVal, int maxVal);
int manualStringLength(const char str[]);
int manualStringEquals(const char s1[], const char s2[]);
int authenticateUser(void);
int addAccount(char accountNames[][MAX_NAME_LENGTH],
               char usernames[][MAX_USERNAME_LENGTH],
               char passwords[][MAX_PASSWORD_LENGTH],
               int passwordLengths[],
               int count);
void viewAccounts(char accountNames[][MAX_NAME_LENGTH],
                  char usernames[][MAX_USERNAME_LENGTH],
                  char passwords[][MAX_PASSWORD_LENGTH],
                  int passwordLengths[],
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

/* Count characters before the '\0' null terminator */
int manualStringLength(const char str[]) {
    int len = 0;
    while (str[len] != '\0') {
        len++;
    }
    return len;
}

/* Compare two null-terminated strings; returns 1 if identical, 0 otherwise */
int manualStringEquals(const char s1[], const char s2[]) {
    int i = 0;
    while (s1[i] != '\0' || s2[i] != '\0') {
        if (s1[i] != s2[i]) {
            return 0;
        }
        i++;
    }
    return 1;
}

/* Authenticate against string master password with 3-attempt lockout */
int authenticateUser(void) {
    char inputPassword[MAX_PASSWORD_LENGTH];
    int attemptCount = 0;
    int loginSuccessful = 0;

    printf("=== Master Password Authentication ===\n");
    printf("(Demo master password: %s)\n\n", MASTER_PASSWORD);

    while (attemptCount < MAX_LOGIN_ATTEMPTS && loginSuccessful == 0) {
        printf("Attempt %d of %d\n", attemptCount + 1, MAX_LOGIN_ATTEMPTS);
        printf("Enter master password (no spaces): ");
        if (scanf("%29s", inputPassword) != 1) {
            clearInputBuffer();
            return 0;
        }
        clearInputBuffer();

        if (manualStringEquals(inputPassword, MASTER_PASSWORD) == 1) {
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

/* Read one account into row 'count' and return the updated total count */
int addAccount(char accountNames[][MAX_NAME_LENGTH],
               char usernames[][MAX_USERNAME_LENGTH],
               char passwords[][MAX_PASSWORD_LENGTH],
               int passwordLengths[],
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

    passwordLengths[count] = manualStringLength(passwords[count]);

    printf("Account '%s' stored successfully! (Password length: %d)\n",
           accountNames[count], passwordLengths[count]);

    return count + 1;
}

void viewAccounts(char accountNames[][MAX_NAME_LENGTH],
                  char usernames[][MAX_USERNAME_LENGTH],
                  char passwords[][MAX_PASSWORD_LENGTH],
                  int passwordLengths[],
                  int count) {
    int i = 0;

    printf("\n=== Stored Accounts (%d/%d) ===\n", count, MAX_ACCOUNTS);
    if (count == 0) {
        printf("No accounts stored yet.\n");
        return;
    }

    for (i = 0; i < count; i++) {
        printf("\nAccount %d:\n", i + 1);
        printf("  Account Name: %s\n", accountNames[i]);
        printf("  Username:     %s\n", usernames[i]);
        printf("  Password:     %s (Length: %d)\n", passwords[i], passwordLengths[i]);
    }
}

int main(void) {
    char accountNames[MAX_ACCOUNTS][MAX_NAME_LENGTH];
    char usernames[MAX_ACCOUNTS][MAX_USERNAME_LENGTH];
    char passwords[MAX_ACCOUNTS][MAX_PASSWORD_LENGTH];
    int passwordLengths[MAX_ACCOUNTS];
    int accountCount = 0;
    int choice = 0;
    int running = 1;

    printf("===================== %s ======================\n", VERSION);
    printf("Module 4.0: 1D & 2D Arrays and Basic C Strings\n\n");

    if (authenticateUser() == 0) {
        return 1;
    }

    while (running == 1) {
        printf("\n=== SecureVault Main Menu ===\n");
        printf("1. Add Account Credential\n");
        printf("2. View All Stored Accounts\n");
        printf("3. Exit\n");
        printf("Enter your choice (1-3): ");
        choice = readIntInRange(1, 3);

        switch (choice) {
            case 1:
                accountCount = addAccount(accountNames, usernames, passwords,
                                          passwordLengths, accountCount);
                break;
            case 2:
                viewAccounts(accountNames, usernames, passwords,
                             passwordLengths, accountCount);
                break;
            case 3:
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
