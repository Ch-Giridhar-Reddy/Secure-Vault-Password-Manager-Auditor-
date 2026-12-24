/*
 * SecureVault v3.2 - Module 3: Recursion & Iterative Comparison
 * Extends v3.1 with recursive and iterative implementations for Fibonacci
 * backoff, password-code digit counting, and layered security scoring.
 */

#include <stdio.h>

#define VERSION "SecureVault v3.2"
#define MAX_LOGIN_ATTEMPTS 3
#define MASTER_PASSWORD_CODE 123456
#define MIN_PASSWORD_LENGTH 6
#define STRONG_PASSWORD_SCORE 70
#define MEDIUM_PASSWORD_SCORE 40
#define MAX_SCORE 100
#define MAX_FIB_INPUT 40

int g_loginStatus = 0;
int g_failedAttempts = 0;
int g_totalOperations = 0;
int g_accountID = 0;
char g_accountLabel = ' ';
int g_passwordCode = 0;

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
int fibonacciRecursive(int n);
int fibonacciIterative(int n);
int countDigitsRecursive(int number);
int countDigitsIterative(int number);
int calculateSecurityScoreRecursive(int layers);
void recursionToolsMenu(void);

/* Recursive Fibonacci: O(2^n) time, capped at MAX_FIB_INPUT */
int fibonacciRecursive(int n) {
    if (n <= 1) {
        return n;
    }
    return fibonacciRecursive(n - 1) + fibonacciRecursive(n - 2);
}

/* Iterative Fibonacci: O(n) time using a simple loop */
int fibonacciIterative(int n) {
    int a = 0, b = 1, c = 0, i = 0;
    if (n <= 1) {
        return n;
    }
    for (i = 2; i <= n; i++) {
        c = a + b;
        a = b;
        b = c;
    }
    return b;
}

/* Recursively count digits in a positive integer by dividing by 10 */
int countDigitsRecursive(int number) {
    if (number < 10) {
        return 1;
    }
    return 1 + countDigitsRecursive(number / 10);
}

/* Iteratively count digits for comparison with countDigitsRecursive */
int countDigitsIterative(int number) {
    int digits = 0;
    if (number == 0) {
        return 1;
    }
    while (number > 0) {
        digits++;
        number /= 10;
    }
    return digits;
}

/* Sum weighted layer points recursively: 10*layers + 10*(layers-1) + ... */
int calculateSecurityScoreRecursive(int layers) {
    if (layers <= 0) {
        return 0;
    }
    return (layers * 10) + calculateSecurityScoreRecursive(layers - 1);
}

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
    printf("\n=== SecureVault Main Menu ===\n");
    printf("1. Enter Account Credential\n");
    printf("2. Check Password Strength\n");
    printf("3. View Stored Credential\n");
    printf("4. Update Password Code\n");
    printf("5. Delete Stored Credential\n");
    printf("6. Recursion Tools (Digit Length, Fibonacci Backoff & Layer Score)\n");
    printf("7. Exit\n");
    printf("Enter your choice (1-7): ");
    return readIntInRange(1, 7);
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
    printf("Credential stored! (Digits detected recursively: %d)\n",
           countDigitsRecursive(g_passwordCode));
}

void viewStoredCredential(void) {
    printf("\n=== Stored Credential ===\n");
    if (g_accountID == 0) {
        printf("No credential stored yet.\n");
    } else {
        printf("Account ID:      %d\n", g_accountID);
        printf("Account Label:   %c\n", g_accountLabel);
        printf("Password Code:   %d\n", g_passwordCode);
        printf("Code Digit Len:  %d (computed recursively)\n",
               countDigitsRecursive(g_passwordCode));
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
    int score = 0;

    if (length >= 8) score += 30;
    else if (length >= MIN_PASSWORD_LENGTH) score += 15;

    if (hasUpper == 1 && hasLower == 1) score += 25;
    else if (hasUpper == 1 || hasLower == 1) score += 10;

    if (hasDigit == 1) score += 20;
    if (hasSpecial == 1) score += 25;

    return score;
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
    percentage = ((float)score / (float)MAX_SCORE) * 100.0f;
    g_totalOperations++;

    if (score >= STRONG_PASSWORD_SCORE) {
        printf("\nPassword Strength: STRONG (%d/100, %.1f%%)\n", score, percentage);
    } else if (score >= MEDIUM_PASSWORD_SCORE) {
        printf("\nPassword Strength: MEDIUM (%d/100, %.1f%%)\n", score, percentage);
    } else {
        printf("\nPassword Strength: WEAK (%d/100, %.1f%%)\n", score, percentage);
    }
}

void recursionToolsMenu(void) {
    int subChoice = 0;
    int n = 0;
    int code = 0;
    int layers = 0;

    printf("\n=== Recursion Tools ===\n");
    printf("1. Fibonacci Backoff Delay (Recursive vs Iterative)\n");
    printf("2. Password Code Digit Counter (Recursive vs Iterative)\n");
    printf("3. Recursive Security Layer Score\n");
    printf("Enter choice (1-3): ");
    subChoice = readIntInRange(1, 3);

    if (subChoice == 1) {
        printf("Enter Fibonacci term n (0-%d): ", MAX_FIB_INPUT);
        n = readIntInRange(0, MAX_FIB_INPUT);
        printf("\nFibonacci(%d) Recursive: %d sec backoff\n", n, fibonacciRecursive(n));
        printf("Fibonacci(%d) Iterative: %d sec backoff\n", n, fibonacciIterative(n));
    } else if (subChoice == 2) {
        printf("Enter positive numeric password code (1-999999999): ");
        code = readIntInRange(1, 999999999);
        printf("\nDigit count (Recursive): %d\n", countDigitsRecursive(code));
        printf("Digit count (Iterative): %d\n", countDigitsIterative(code));
    } else {
        printf("Enter number of security layers (0-10): ");
        layers = readIntInRange(0, 10);
        printf("\nRecursive security score for %d layer(s): %d\n",
               layers, calculateSecurityScoreRecursive(layers));
    }
    g_totalOperations++;
}

int main(void) {
    int choice = 0;
    int running = 1;

    printf("===================== %s ======================\n", VERSION);
    printf("Module 3.2: Functions, Scope & Recursion\n\n");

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
            case 6: recursionToolsMenu(); break;
            case 7:
                running = 0;
                printf("Session summary: %d failed login(s), %d vault operation(s).\n",
                       g_failedAttempts, g_totalOperations);
                printf("Exiting SecureVault. Goodbye!\n");
                break;
            default:
                printf("Invalid choice.\n");
                break;
        }
    }

    return 0;
}
