package com.passwordmanager.util;

import java.util.regex.Pattern;

public class Validator {
    
    private static final int MIN_PASSWORD_LENGTH = 8;
    private static final int MAX_PASSWORD_LENGTH = 128;
    
    private static final Pattern EMAIL_PATTERN = Pattern.compile(
        "^[a-zA-Z0-9_+&*-]+(?:\\.[a-zA-Z0-9_+&*-]+)*@(?:[a-zA-Z0-9-]+\\.)+[a-zA-Z]{2,7}$"
    );
    
    private static final Pattern WEBSITE_PATTERN = Pattern.compile(
        "^(https?://)?([a-zA-Z0-9-]+\\.)+[a-zA-Z]{2,}(/.*)?$"
    );
    
    public static boolean isValidString(String input) {
        return input != null && !input.trim().isEmpty();
    }
    
    public static boolean isValidEmail(String email) {
        return isValidString(email) && EMAIL_PATTERN.matcher(email.trim()).matches();
    }
    
    public static boolean isValidWebsite(String website) {
        return isValidString(website) && WEBSITE_PATTERN.matcher(website.trim()).matches();
    }
    
    public static boolean isValidUsername(String username) {
        if (!isValidString(username)) return false;
        
        String trimmed = username.trim();
        return trimmed.length() >= 3 && 
               trimmed.length() <= 50 && 
               Pattern.matches("^[a-zA-Z0-9._-]+$", trimmed);
    }
    
    public static PasswordStrength checkPasswordStrength(String password) {
        if (password == null) return PasswordStrength.INVALID;
        
        int length = password.length();
        if (length < MIN_PASSWORD_LENGTH) return PasswordStrength.INVALID;
        if (length > MAX_PASSWORD_LENGTH) return PasswordStrength.INVALID;
        
        int score = 0;
        
        if (length >= 8) score += 1;
        if (length >= 12) score += 1;
        if (length >= 16) score += 1;
        
        if (Pattern.compile(".*[a-z].*").matcher(password).matches()) score += 1;
        if (Pattern.compile(".*[A-Z].*").matcher(password).matches()) score += 1;
        if (Pattern.compile(".*[0-9].*").matcher(password).matches()) score += 1;
        if (Pattern.compile(".*[!@#$%^&*()_+\\-=\\[\\]{}|;:,.<>?].*").matcher(password).matches()) score += 1;
        
        if (!hasCommonPatterns(password)) score += 1;
        
        if (score <= 3) return PasswordStrength.WEAK;
        else if (score <= 5) return PasswordStrength.MEDIUM;
        else if (score <= 7) return PasswordStrength.STRONG;
        else return PasswordStrength.VERY_STRONG;
    }
    
    private static boolean hasCommonPatterns(String password) {
        String lower = password.toLowerCase();
        
        String[] commonPatterns = {
            "123456", "abcdef", "qwerty", "password", "admin", "letmein",
            "welcome", "monkey", "dragon", "master", "login", "access"
        };
        
        for (String pattern : commonPatterns) {
            if (lower.contains(pattern)) return true;
        }
        
        if (Pattern.compile(".*(.)\\1{2,}.*").matcher(password).matches()) return true;
        
        return false;
    }
    
    public static ValidationResult validateMasterPassword(String masterPassword) {
        if (!isValidString(masterPassword)) {
            return new ValidationResult(false, "Master password cannot be empty");
        }
        
        PasswordStrength strength = checkPasswordStrength(masterPassword);
        
        switch (strength) {
            case INVALID:
                return new ValidationResult(false, 
                    "Master password must be between " + MIN_PASSWORD_LENGTH + 
                    " and " + MAX_PASSWORD_LENGTH + " characters");
            case WEAK:
                return new ValidationResult(false, 
                    "Master password is too weak. Please include uppercase, lowercase, numbers, and symbols");
            case MEDIUM:
                return new ValidationResult(true, 
                    "Master password strength: Medium. Consider making it stronger");
            case STRONG:
                return new ValidationResult(true, 
                    "Master password strength: Strong");
            case VERY_STRONG:
                return new ValidationResult(true, 
                    "Master password strength: Very Strong");
            default:
                return new ValidationResult(false, "Password validation failed");
        }
    }
    
    public static ValidationResult validateCredential(String website, String username, String password) {
        if (!isValidString(website)) {
            return new ValidationResult(false, "Website cannot be empty");
        }
        
        if (!isValidString(username)) {
            return new ValidationResult(false, "Username cannot be empty");
        }
        
        if (!isValidString(password)) {
            return new ValidationResult(false, "Password cannot be empty");
        }
        
        if (website.length() > 200) {
            return new ValidationResult(false, "Website URL too long (max 200 characters)");
        }
        
        if (username.length() > 100) {
            return new ValidationResult(false, "Username too long (max 100 characters)");
        }
        
        if (password.length() > MAX_PASSWORD_LENGTH) {
            return new ValidationResult(false, 
                "Password too long (max " + MAX_PASSWORD_LENGTH + " characters)");
        }
        
        return new ValidationResult(true, "Credential data is valid");
    }
    
    public static String sanitizeInput(String input) {
        if (input == null) return "";
        return input.trim().replaceAll("[\\r\\n\\t]", " ");
    }
    
    public static class ValidationResult {
        private final boolean success;
        private final String message;
        
        public ValidationResult(boolean success, String message) {
            this.success = success;
            this.message = message;
        }
        
        public boolean isSuccess() {
            return success;
        }
        
        public String getMessage() {
            return message;
        }
    }
    
    public enum PasswordStrength {
        INVALID("Invalid"),
        WEAK("Weak"),
        MEDIUM("Medium"),
        STRONG("Strong"),
        VERY_STRONG("Very Strong");
        
        private final String displayName;
        
        PasswordStrength(String displayName) {
            this.displayName = displayName;
        }
        
        public String getDisplayName() {
            return displayName;
        }
    }
}
