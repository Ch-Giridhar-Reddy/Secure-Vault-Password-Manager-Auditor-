/*
 * SecureVault v2.1 - Module 2: Interactive Menu with CRUD Operations
 * Extends v2.0 with a repeating do-while menu and switch statement
 * supporting store, view, update, and delete for one credential.
 */

#include <stdio.h>

#define VERSION "SecureVault v2.1"
#define MAX_LOGIN_ATTEMPTS 3
#define MASTER_PASSWORD_CODE 123456

int main(void) {
    int masterCode = 0;
    int attemptCount = 0;
    int loginSuccessful = 0;
    int choice = 0;
    int accountID = 0;       /* 0 indicates no credential is currently stored */
    char accountLabel = ' ';
    int passwordCode = 0;
    int running = 1;
    int ch = 0;

    printf("===================== %s ======================\n", VERSION);
    printf("Module 2.1: Login Attempts + Interactive Menu\n\n");

    /* Master code authentication with 3-attempt lockout */
    while (attemptCount < MAX_LOGIN_ATTEMPTS && loginSuccessful == 0) {
        printf("=== Master Code Authentication ===\n");
        printf("Attempt %d of %d\n", attemptCount + 1, MAX_LOGIN_ATTEMPTS);
        printf("Enter your master code (numeric): ");

        if (scanf("%d", &masterCode) != 1) {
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

    /* Main interactive menu loop */
    do {
        printf("\n=== SecureVault Main Menu ===\n");
        printf("1. Enter / Store Account Credential\n");
        printf("2. View Stored Credential\n");
        printf("3. Update Stored Password Code\n");
        printf("4. Delete Stored Credential\n");
        printf("5. Exit\n");
        printf("Enter your choice: ");

        if (scanf("%d", &choice) != 1) {
            while ((ch = getchar()) != '\n' && ch != EOF) { }
            printf("Invalid input! Please enter a number between 1 and 5.\n");
            continue;
        }

        switch (choice) {
            case 1:
                printf("\n=== Account Entry ===\n");
                do {
                    printf("Enter account ID (1=Gmail, 2=Facebook, 3=Twitter): ");
                    if (scanf("%d", &accountID) != 1) {
                        while ((ch = getchar()) != '\n' && ch != EOF) { }
                        accountID = 0;
                    }
                    if (accountID < 1 || accountID > 3) {
                        printf("Invalid account ID. Enter 1, 2, or 3.\n");
                    }
                } while (accountID < 1 || accountID > 3);

                printf("Enter account label (G/F/T): ");
                scanf(" %c", &accountLabel);
                while ((ch = getchar()) != '\n' && ch != EOF) { }

                do {
                    printf("Enter password code (positive numeric): ");
                    if (scanf("%d", &passwordCode) != 1) {
                        while ((ch = getchar()) != '\n' && ch != EOF) { }
                        passwordCode = -1;
                    }
                    if (passwordCode <= 0) {
                        printf("Invalid code. Enter a positive integer.\n");
                    }
                } while (passwordCode <= 0);

                printf("Credential stored successfully!\n");
                break;

            case 2:
                printf("\n=== Stored Credential ===\n");
                if (accountID == 0) {
                    printf("No credential stored yet.\n");
                } else {
                    printf("Account ID:    %d\n", accountID);
                    printf("Account Label: %c\n", accountLabel);
                    printf("Password Code: %d\n", passwordCode);
                }
                break;

            case 3:
                printf("\n=== Update Password Code ===\n");
                if (accountID == 0) {
                    printf("No credential stored yet. Add one first.\n");
                } else {
                    do {
                        printf("Enter new password code (positive numeric): ");
                        if (scanf("%d", &passwordCode) != 1) {
                            while ((ch = getchar()) != '\n' && ch != EOF) { }
                            passwordCode = -1;
                        }
                        if (passwordCode <= 0) {
                            printf("Invalid code. Enter a positive integer.\n");
                        }
                    } while (passwordCode <= 0);
                    printf("Password code updated successfully!\n");
                }
                break;

            case 4:
                printf("\n=== Delete Stored Credential ===\n");
                if (accountID == 0) {
                    printf("No credential stored to delete.\n");
                } else {
                    /* Reset fields to mark slot empty */
                    accountID = 0;
                    accountLabel = ' ';
                    passwordCode = 0;
                    printf("Credential deleted successfully!\n");
                }
                break;

            case 5:
                running = 0;
                printf("Exiting SecureVault. Goodbye!\n");
                break;

            default:
                printf("Invalid choice. Please select 1-5.\n");
                break;
        }
    } while (running == 1);

    return 0;
}
