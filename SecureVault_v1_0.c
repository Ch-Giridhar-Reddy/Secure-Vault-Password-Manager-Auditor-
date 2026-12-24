/*
 * SecureVault v1.0 - Module 1: Basic C Constructs
 * Demonstrates variables, constants, data types, and formatted I/O.
 * Uses numeric/char placeholders until strings are introduced in Module 4.
 */

#include <stdio.h>

#define VERSION "SecureVault v1.0"
#define MASTER_PASSWORD_CODE 123456
#define MAX_LOGIN_ATTEMPTS 3

int main(void) {
    const float MIN_STRENGTH_TARGET = 70.0f;

    int masterCode = 0;
    int accountID = 0;       /* 1 = Gmail, 2 = Facebook, 3 = Twitter */
    char accountLabel = ' '; /* Single-letter label: G, F, or T */
    int passwordCode = 0;
    int passwordLength = 0;
    float versionNumber = 1.0f;

    printf("===================== %s ======================\n", VERSION);
    printf("Release: %.1f | Module 1: Basic C Constructs\n", versionNumber);
    printf("Max Allowed Login Attempts: %d | Target Strength: %.1f%%\n\n",
           MAX_LOGIN_ATTEMPTS, MIN_STRENGTH_TARGET);

    /* Authenticate with a single numeric master code check */
    printf("=== Master Code Authentication ===\n");
    printf("Enter your master code (numeric, default 123456): ");
    if (scanf("%d", &masterCode) != 1) {
        printf("Invalid numeric input. Program exiting.\n");
        return 1;
    }

    if (masterCode == MASTER_PASSWORD_CODE) {
        printf("Authentication successful!\n\n");
    } else {
        printf("Authentication failed. Program exiting.\n");
        return 1;
    }

    /* Read one account credential using basic integral types */
    printf("=== Account Entry ===\n");
    printf("Enter account ID (1=Gmail, 2=Facebook, 3=Twitter): ");
    if (scanf("%d", &accountID) != 1) {
        printf("Invalid account ID input. Program exiting.\n");
        return 1;
    }

    /* Leading space skips leftover newline in the input buffer */
    printf("Enter account label (G/F/T): ");
    if (scanf(" %c", &accountLabel) != 1) {
        printf("Invalid account label input. Program exiting.\n");
        return 1;
    }

    printf("Enter password code (numeric): ");
    if (scanf("%d", &passwordCode) != 1) {
        printf("Invalid password code input. Program exiting.\n");
        return 1;
    }

    printf("Enter estimated password length: ");
    if (scanf("%d", &passwordLength) != 1) {
        printf("Invalid length input. Program exiting.\n");
        return 1;
    }

    printf("\n=== Credential Stored ===\n");
    printf("+------------------+------------------+\n");
    printf("| Field            | Value            |\n");
    printf("+------------------+------------------+\n");
    printf("| Account ID       | %-16d |\n", accountID);
    printf("| Account Label    | %-16c |\n", accountLabel);
    printf("| Password Code    | %-16d |\n", passwordCode);
    printf("| Password Length  | %-16d |\n", passwordLength);
    printf("+------------------+------------------+\n");

    printf("\nSecureVault Module 1 session complete.\n");
    return 0;
}
