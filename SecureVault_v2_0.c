/*
 * SecureVault v2.0 - Module 2: Login Attempts, Lockout & Input Validation
 * Extends v1.0 with a pretest while loop for 3-attempt lockout and
 * do-while loops to validate credential inputs.
 */

#include <stdio.h>

#define VERSION "SecureVault v2.0"
#define MAX_LOGIN_ATTEMPTS 3
#define MASTER_PASSWORD_CODE 123456

int main(void) {
    int masterCode = 0;
    int attemptCount = 0;
    int loginSuccessful = 0;
    int accountID = 0;
    char accountLabel = ' ';
    int passwordCode = 0;
    int inputValid = 0;
    int ch = 0;

    printf("===================== %s ======================\n", VERSION);
    printf("Module 2.0: Login Attempts, Lockout & Validation\n\n");

    /* Allow up to MAX_LOGIN_ATTEMPTS before locking access */
    while (attemptCount < MAX_LOGIN_ATTEMPTS && loginSuccessful == 0) {
        printf("=== Master Code Authentication ===\n");
        printf("Attempt %d of %d\n", attemptCount + 1, MAX_LOGIN_ATTEMPTS);
        printf("Enter your master code (numeric): ");

        if (scanf("%d", &masterCode) != 1) {
            /* Discard non-numeric characters so scanf does not loop endlessly */
            while ((ch = getchar()) != '\n' && ch != EOF) { }
            printf("Invalid input! Please enter numbers only.\n\n");
            attemptCount++;
            if (attemptCount >= MAX_LOGIN_ATTEMPTS) {
                printf("ACCOUNT LOCKED! Maximum login attempts exceeded.\n");
                return 1;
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
                return 1;
            }
        }
    }

    /* Validate each credential field using post-test do-while loops */
    printf("=== Account Entry ===\n");

    do {
        printf("Enter account ID (1=Gmail, 2=Facebook, 3=Twitter): ");
        if (scanf("%d", &accountID) != 1) {
            while ((ch = getchar()) != '\n' && ch != EOF) { }
            accountID = 0;
        }
        if (accountID < 1 || accountID > 3) {
            printf("Invalid account ID. Please enter 1, 2, or 3.\n");
        }
    } while (accountID < 1 || accountID > 3);

    do {
        printf("Enter account label (G/F/T): ");
        inputValid = scanf(" %c", &accountLabel);
        while ((ch = getchar()) != '\n' && ch != EOF) { }
        if (inputValid != 1 ||
            (accountLabel != 'G' && accountLabel != 'g' &&
             accountLabel != 'F' && accountLabel != 'f' &&
             accountLabel != 'T' && accountLabel != 't')) {
            printf("Invalid label. Please enter G, F, or T.\n");
            inputValid = 0;
        }
    } while (inputValid == 0);

    do {
        printf("Enter password code (positive numeric): ");
        if (scanf("%d", &passwordCode) != 1) {
            while ((ch = getchar()) != '\n' && ch != EOF) { }
            passwordCode = -1;
        }
        if (passwordCode <= 0) {
            printf("Invalid password code. Please enter a positive integer.\n");
        }
    } while (passwordCode <= 0);

    printf("\n=== Credential Stored ===\n");
    printf("Account ID:    %d\n", accountID);
    printf("Account Label: %c\n", accountLabel);
    printf("Password Code: %d\n", passwordCode);

    printf("\nSecureVault v2.0 session complete.\n");
    return 0;
}
