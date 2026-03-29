package com.passwordmanager;

import com.passwordmanager.model.Credential;
import com.passwordmanager.handler.FileHandler;
import com.passwordmanager.util.*;
import java.util.*;

public class PasswordManager {
    private static List<Credential> credentials = new ArrayList<>();
    private static String masterPassword;
    private static Scanner scanner = new Scanner(System.in);

    public static void main(String[] args) {
        System.out.println("\n====================================================");
        System.out.println("             SECURE PASSWORD MANAGER");
        System.out.println("       Your credentials are AES-256 encrypted");
        System.out.println("====================================================\n");

        try {
            authenticateUser();
            loadExistingCredentials();
            showMainMenu();
        } catch (Exception e) {
            System.err.println("Critical error: " + e.getMessage());
            System.exit(1);
        } finally {
            scanner.close();
        }
    }

    private static void authenticateUser() throws Exception {
        System.out.println("\n---------------- AUTHENTICATION ----------------");
        System.out.print("Enter master password: ");
        String inputPassword = scanner.nextLine();

        if (FileHandler.dataFileExists()) {
            try {
                FileHandler.loadCredentials(inputPassword);
                masterPassword = inputPassword;
                System.out.println("\n[✓] Authentication successful!\n");
            } catch (Exception e) {
                System.out.println("\n[!] Invalid master password!\n");
                System.exit(1);
            }
        } else {
            Validator.ValidationResult result = Validator.validateMasterPassword(inputPassword);
            if (!result.isSuccess()) {
                System.out.println("\n[!] " + result.getMessage() + "\n");
                System.exit(1);
            }
            masterPassword = inputPassword;
            System.out.println("\n[✓] Master password set successfully!\n");
        }
    }

    private static void loadExistingCredentials() {
        try {
            credentials = FileHandler.loadCredentials(masterPassword);
            System.out.println("[✓] Loaded " + credentials.size() + " credentials from secure storage.\n");
        } catch (Exception e) {
            System.out.println("[!] Starting with empty credential vault.\n");
            credentials = new ArrayList<>();
        }
    }

    private static void showMainMenu() {
        while (true) {
            System.out.println(
                "====================================================\n" +
                "                 SECURE PASSWORD MANAGER            \n" +
                "====================================================");
            System.out.println(
                "  [1] Add New Credential\n" +
                "  [2] View All Credentials\n" +
                "  [3] Search Credentials\n" +
                "  [4] Update Credential\n" +
                "  [5] Delete Credential\n" +
                "  [6] Generate Strong Password\n" +
                "  [7] Export Backup\n" +
                "  [8] Change Master Password\n" +
                "  [9] Exit\n" +
                " [10] Import/Restore from Backup\n" +
                "----------------------------------------------------");
            System.out.print("  Enter your choice (1-10): ");

            try {
                int choice = Integer.parseInt(scanner.nextLine().trim());
                handleMenuChoice(choice);
            } catch (NumberFormatException e) {
                System.out.println("\n[!] Invalid input. Please enter a number between 1-10.\n");
            }
        }
    }

    private static void handleMenuChoice(int choice) {
        try {
            switch (choice) {
                case 1: addCredential(); break;
                case 2: viewAllCredentials(); break;
                case 3: searchCredentials(); break;
                case 4: updateCredential(); break;
                case 5: deleteCredential(); break;
                case 6: generatePassword(); break;
                case 7: exportBackup(); break;
                case 8: changeMasterPassword(); break;
                case 9: exitApplication(); break;
                case 10: importBackup(); break;
                default: System.out.println("\n[!] Invalid option. Please choose 1-10.\n");
            }
        } catch (Exception e) {
            System.err.println("\n[!] Error: " + e.getMessage() + "\n");
        }
    }

    private static void addCredential() throws Exception {
        System.out.println("\n---------------- ADD NEW CREDENTIAL ----------------");
        System.out.print("Website: ");
        String website = Validator.sanitizeInput(scanner.nextLine());

        System.out.print("Username: ");
        String username = Validator.sanitizeInput(scanner.nextLine());

        System.out.print("Password: ");
        String password = scanner.nextLine();

        System.out.print("Notes (optional): ");
        String notes = Validator.sanitizeInput(scanner.nextLine());

        Validator.ValidationResult result = Validator.validateCredential(website, username, password);
        if (!result.isSuccess()) {
            System.out.println("\n[!] " + result.getMessage() + "\n");
            return;
        }

        Credential credential = new Credential(website, username, password, notes);
        credentials.add(credential);

        FileHandler.saveCredentials(credentials, masterPassword);
        System.out.println("\n[✓] Credential added successfully!\n");
    }

    private static void viewAllCredentials() {
        System.out.println("\n---------------- ALL CREDENTIALS ----------------");
        if (credentials.isEmpty()) {
            System.out.println("[!] No credentials stored.\n");
            return;
        }
        System.out.printf("%-4s%-25s%-20s%-20s\n", "No.", "Website", "Username", "Password");
        System.out.println("--------------------------------------------------------------");
        for (int i = 0; i < credentials.size(); i++) {
            Credential cred = credentials.get(i);
            System.out.printf("%-4d%-25s%-20s%-20s\n", (i + 1), cred.getWebsite(), cred.getUsername(), "****");
        }
        System.out.print("\nShow actual passwords? (y/N): ");
        String showPasswords = scanner.nextLine().trim();
        if (showPasswords.equalsIgnoreCase("y") || showPasswords.equalsIgnoreCase("yes")) {
            System.out.println("\n------- Credentials With Passwords -------");
            for (int i = 0; i < credentials.size(); i++) {
                System.out.println("\n[" + (i + 1) + "]");
                System.out.println(credentials.get(i).toString());
            }
        }
        System.out.println();
    }

    
    private static void searchCredentials() {
        System.out.println("\n---------------- SEARCH CREDENTIALS ----------------");
        System.out.print("Enter search term (website or username): ");
        String searchTerm = scanner.nextLine().toLowerCase();

        List<Credential> matches = new ArrayList<>();
        for (Credential cred : credentials) {
            if (cred.getWebsite().toLowerCase().contains(searchTerm) || 
                cred.getUsername().toLowerCase().contains(searchTerm)) {
                matches.add(cred);
            }
        }

        if (matches.isEmpty()) {
            System.out.println("\n[!] No matching credentials found.\n");
            return;
        }

        System.out.println("--------------------------------------------------------------");
        System.out.printf("%-4s%-25s%-20s%-20s\n", "No.", "Website", "Username", "Password");
        System.out.println("--------------------------------------------------------------");
        for (int i = 0; i < matches.size(); i++) {
            Credential cred = matches.get(i);
            System.out.printf("%-4d%-25s%-20s%-20s\n", (i + 1), cred.getWebsite(), cred.getUsername(), "****");
        }

        System.out.print("\nShow actual passwords? (y/N): ");
        String showPasswords = scanner.nextLine().trim();
        if (showPasswords.equalsIgnoreCase("y") || showPasswords.equalsIgnoreCase("yes")) {
            System.out.println("\n------- Matching Credentials With Passwords -------");
            for (int i = 0; i < matches.size(); i++) {
                System.out.println("\n[" + (i + 1) + "]");
                System.out.println(matches.get(i).toString());
            }
        }
        System.out.println();
    }

    private static void updateCredential() throws Exception {
        if (credentials.isEmpty()) {
            System.out.println("\n[!] No credentials to update.\n");
            return;
        }

        System.out.println("\n---------------- UPDATE CREDENTIAL ----------------");
        viewAllCredentials();
        System.out.print("Enter credential number to update: ");
        try {
            int index = Integer.parseInt(scanner.nextLine()) - 1;
            if (index < 0 || index >= credentials.size()) {
                System.out.println("\n[!] Invalid credential number.\n");
                return;
            }

            Credential cred = credentials.get(index);
            System.out.println("\nUpdating credential for Website: " + cred.getWebsite() + ", Username: " + cred.getUsername());

            System.out.print("New password [hidden]: ");
            String password = scanner.nextLine();
            if (!password.trim().isEmpty()) {
                cred.setPassword(password);
            } else {
                System.out.println("[!] Password not updated (blank input).");
            }

            System.out.print("New notes [" + (cred.getNotes() != null ? cred.getNotes() : "none") + "]: ");
            String notes = scanner.nextLine();
            if (!notes.trim().isEmpty()) {
                cred.setNotes(Validator.sanitizeInput(notes));
            }

            FileHandler.saveCredentials(credentials, masterPassword);
            System.out.println("\n[✓] Password/notes updated successfully!\n");

        } catch (NumberFormatException e) {
            System.out.println("\n[!] Invalid number format.\n");
        }
    }

    private static void deleteCredential() throws Exception {
        if (credentials.isEmpty()) {
            System.out.println("\n[!] No credentials to delete.\n");
            return;
        }

        viewAllCredentials();
        System.out.print("Enter credential number to delete: ");
        try {
            int index = Integer.parseInt(scanner.nextLine()) - 1;
            if (index < 0 || index >= credentials.size()) {
                System.out.println("\n[!] Invalid credential number.\n");
                return;
            }

            Credential cred = credentials.get(index);
            System.out.print("Delete '" + cred.getWebsite() + "' / '" + cred.getUsername() + "'? (y/N): ");
            String confirm = scanner.nextLine();

            if (confirm.equalsIgnoreCase("y") || confirm.equalsIgnoreCase("yes")) {
                credentials.remove(index);
                FileHandler.saveCredentials(credentials, masterPassword);
                System.out.println("\n[✓] Credential deleted successfully!\n");
            } else {
                System.out.println("\nDeletion cancelled.\n");
            }

        } catch (NumberFormatException e) {
            System.out.println("\n[!] Invalid number format.\n");
        }
    }

    private static void generatePassword() {
        System.out.println("\n---------------- GENERATE STRONG PASSWORD ----------------");
        System.out.print("Password length (8-64): ");

        try {
            int length = Integer.parseInt(scanner.nextLine());
            if (length < 8 || length > 64) {
                System.out.println("\n[!] Length must be between 8 and 64 characters.\n");
                return;
            }

            System.out.print("Include symbols? (Y/n): ");
            String includeSymbols = scanner.nextLine();
            boolean useSymbols = !includeSymbols.equalsIgnoreCase("n") && !includeSymbols.equalsIgnoreCase("no");

            String generatedPassword = EncryptionUtil.generatePassword(length, useSymbols);
            System.out.println("\n[✓] Generated password: " + generatedPassword);

            Validator.PasswordStrength strength = Validator.checkPasswordStrength(generatedPassword);
            System.out.println("Password strength: " + strength.getDisplayName() + "\n");

        } catch (NumberFormatException e) {
            System.out.println("\n[!] Invalid number format.\n");
        }
    }

    private static void exportBackup() throws Exception {
        System.out.println("\n---------------- EXPORT BACKUP ----------------");
        System.out.print("Enter backup file path (e.g., C:\\backup.dat): ");
        String exportPath = scanner.nextLine().trim();
        if (exportPath.isEmpty()) {
            exportPath = "backup_" + System.currentTimeMillis() + ".dat";
            System.out.println("Using default backup path: " + exportPath);
        }
        FileHandler.exportCredentials(credentials, masterPassword, exportPath);
        System.out.println("\n[✓] Backup exported to: " + exportPath + "\n");
    }

    private static void importBackup() throws Exception {
        System.out.println("\n---------------- IMPORT/RESTORE BACKUP ----------------");
        System.out.print("Enter full path to backup file (e.g., C:\\password.dat): ");
        String importPath = scanner.nextLine().trim();

        if (importPath.isEmpty()) {
            System.out.println("\n[!] Backup file path cannot be empty.\n");
            return;
        }

        try {
            List<Credential> importedCredentials = FileHandler.importCredentials(importPath, masterPassword);
            int importCount = 0;
            for (Credential c : importedCredentials) {
                if (!credentials.contains(c)) {
                    credentials.add(c);
                    importCount++;
                }
            }
            FileHandler.saveCredentials(credentials, masterPassword);
            System.out.println("\n[✓] Successfully imported " + importCount + " new credential(s)!\n");
        } catch (Exception e) {
            System.out.println("\n[!] Import failed: " + e.getMessage() + "\n");
        }
    }

    private static void changeMasterPassword() throws Exception {
        System.out.println("\n---------------- CHANGE MASTER PASSWORD ----------------");
        System.out.print("Enter current master password: ");
        String currentPassword = scanner.nextLine();

        if (!currentPassword.equals(masterPassword)) {
            System.out.println("\n[!] Incorrect current password!\n");
            return;
        }

        System.out.print("Enter new master password: ");
        String newPassword = scanner.nextLine();

        Validator.ValidationResult result = Validator.validateMasterPassword(newPassword);
        if (!result.isSuccess()) {
            System.out.println("\n[!] " + result.getMessage() + "\n");
            return;
        }

        System.out.print("Confirm new master password: ");
        String confirmPassword = scanner.nextLine();

        if (!newPassword.equals(confirmPassword)) {
            System.out.println("\n[!] Passwords do not match!\n");
            return;
        }

        masterPassword = newPassword;
        FileHandler.saveCredentials(credentials, masterPassword);
        System.out.println("\n[✓] Master password changed successfully!\n");
    }

    private static void exitApplication() throws Exception {
        System.out.println("\n---------------- EXIT ----------------");
        FileHandler.saveCredentials(credentials, masterPassword);
        System.out.println("[✓] All data saved securely.\nThank you for using Secure Password Manager!\n");
        System.exit(0);
    }
}
