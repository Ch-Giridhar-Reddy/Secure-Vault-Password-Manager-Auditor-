/*
 * SecureVault v2.2 - Module 2: Security Audit & Complete Decision/Loop Logic
 * Extends v2.1 with rule-based password strength scoring, explicit float
 * conversion, ternary classification, and a for-loop strength meter.
 */

#include <stdio.h>

#define VERSION "SecureVault v2.2"
#define MAX_LOGIN_ATTEMPTS 3
#define MASTER_PASSWORD_CODE 123456
#define MIN_PASSWORD_LENGTH 6
#define STRONG_PASSWORD_SCORE 70
#define MEDIUM_PASSWORD_SCORE 40
#define MAX_SCORE 100

int main(void) {
    int masterCode = 0;
    int attemptCount = 0;
    int loginSuccessful = 0;
    int choice = 0;
    int accountID = 0;
    char accountLabel = ' ';
    int passwordCode = 0;
    int running = 1;
    int ch = 0;

    int passwordLength = 0;
    int hasUpper = 0, hasLower = 0, hasDigit = 0, hasSpecial = 0;
    int strengthScore = 0;
    float strengthPercentage = 0.0f;
    int barUnits = 0;
    int i = 0;

    printf("===================== %s ======================\n", VERSION);
    printf("Module 2.2: Login Attempts + Menu + Security Audit\n\n");

    /* Authenticate with 3-attempt lockout */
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

    /* Main menu loop */
    do {
        printf("\n=== SecureVault Main Menu ===\n");
        printf("1. Enter / Store Account Credential\n");
        printf("2. Check Password Strength\n");
        printf("3. View Stored Credential\n");
        printf("4. Update Stored Password Code\n");
        printf("5. Delete Stored Credential\n");
        printf("6. Exit\n");
        printf("Enter your choice: ");

        if (scanf("%d", &choice) != 1) {
            while ((ch = getchar()) != '\n' && ch != EOF) { }
            printf("Invalid input! Please enter a number between 1 and 6.\n");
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
                printf("\n=== Password Strength Audit ===\n");
                do {
                    printf("Enter password length (1-64): ");
                    if (scanf("%d", &passwordLength) != 1) {
                        while ((ch = getchar()) != '\n' && ch != EOF) { }
                        passwordLength = 0;
                    }
                    if (passwordLength < 1 || passwordLength > 64) {
                        printf("Please enter a valid length between 1 and 64.\n");
                    }
                } while (passwordLength < 1 || passwordLength > 64);

                do {
                    printf("Contains uppercase? (1=Yes, 0=No): ");
                    if (scanf("%d", &hasUpper) != 1) {
                        while ((ch = getchar()) != '\n' && ch != EOF) { }
                        hasUpper = -1;
                    }
                } while (hasUpper != 0 && hasUpper != 1);

                do {
                    printf("Contains lowercase? (1=Yes, 0=No): ");
                    if (scanf("%d", &hasLower) != 1) {
                        while ((ch = getchar()) != '\n' && ch != EOF) { }
                        hasLower = -1;
                    }
                } while (hasLower != 0 && hasLower != 1);

                do {
                    printf("Contains digit? (1=Yes, 0=No): ");
                    if (scanf("%d", &hasDigit) != 1) {
                        while ((ch = getchar()) != '\n' && ch != EOF) { }
                        hasDigit = -1;
                    }
                } while (hasDigit != 0 && hasDigit != 1);

                do {
                    printf("Contains special character? (1=Yes, 0=No): ");
                    if (scanf("%d", &hasSpecial) != 1) {
                        while ((ch = getchar()) != '\n' && ch != EOF) { }
                        hasSpecial = -1;
                    }
                } while (hasSpecial != 0 && hasSpecial != 1);

                /* Score password out of 100 using length and character variety */
                strengthScore = 0;
                if (passwordLength >= 8) {
                    strengthScore += 30;
                } else if (passwordLength >= MIN_PASSWORD_LENGTH) {
                    strengthScore += 15;
                }

                if (hasUpper == 1 && hasLower == 1) {
                    strengthScore += 25;
                } else if (hasUpper == 1 || hasLower == 1) {
                    strengthScore += 10;
                }

                if (hasDigit == 1) strengthScore += 20;
                if (hasSpecial == 1) strengthScore += 25;

                /* Explicit cast to float avoids integer division */
                strengthPercentage = ((float)strengthScore / (float)MAX_SCORE) * 100.0f;

                if (strengthScore >= STRONG_PASSWORD_SCORE) {
                    printf("\nPassword Strength: STRONG\n");
                } else if (strengthScore >= MEDIUM_PASSWORD_SCORE) {
                    printf("\nPassword Strength: MEDIUM\n");
                } else {
                    printf("\nPassword Strength: WEAK\n");
                }

                printf("Score: %d/%d (%.1f%%)\n", strengthScore, MAX_SCORE, strengthPercentage);

                /* Render a 10-slot visual strength bar */
                barUnits = strengthScore / 10;
                printf("Meter: [");
                for (i = 0; i < 10; i++) {
                    printf("%c", (i < barUnits) ? '#' : '-');
                }
                printf("]\n");

                printf("Status: %s\n",
                       (strengthScore >= STRONG_PASSWORD_SCORE)
                           ? "Safe to use."
                           : "Consider making this password stronger.");
                break;

            case 3:
                printf("\n=== Stored Credential ===\n");
                if (accountID == 0) {
                    printf("No credential stored yet.\n");
                } else {
                    printf("Account ID:    %d\n", accountID);
                    printf("Account Label: %c\n", accountLabel);
                    printf("Password Code: %d\n", passwordCode);
                }
                break;

            case 4:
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

            case 5:
                printf("\n=== Delete Stored Credential ===\n");
                if (accountID == 0) {
                    printf("No credential stored to delete.\n");
                } else {
                    accountID = 0;
                    accountLabel = ' ';
                    passwordCode = 0;
                    printf("Credential deleted successfully!\n");
                }
                break;

            case 6:
                running = 0;
                printf("Exiting SecureVault. Goodbye!\n");
                break;

            default:
                printf("Invalid choice. Please select 1-6.\n");
                break;
        }
    } while (running == 1);

    return 0;
}
