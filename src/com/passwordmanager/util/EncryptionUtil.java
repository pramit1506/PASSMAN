package com.passwordmanager.util;

import javax.crypto.*;
import javax.crypto.spec.*;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import java.util.Base64;
import javax.crypto.spec.PBEKeySpec;

public class EncryptionUtil {
    
    private static final String ALGORITHM = "AES";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final String KEY_DERIVATION_ALGORITHM = "PBKDF2WithHmacSHA256";
    
    private static final int GCM_IV_LENGTH = 12;
    private static final int AES_KEY_LENGTH = 256;
    private static final int SALT_LENGTH = 32;
    private static final int PBKDF2_ITERATIONS = 100000;
    
    public static String encrypt(String plaintext, String password) throws Exception {
        if (plaintext == null || password == null) {
            throw new IllegalArgumentException("Plaintext and password cannot be null");
        }
        
        byte[] salt = generateRandomBytes(SALT_LENGTH);
        SecretKey secretKey = deriveKeyFromPassword(password, salt);
        
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.ENCRYPT_MODE, secretKey);
        
        byte[] iv = cipher.getIV();
        byte[] ciphertext = cipher.doFinal(plaintext.getBytes("UTF-8"));
        
        byte[] encryptedData = new byte[salt.length + iv.length + ciphertext.length];
        System.arraycopy(salt, 0, encryptedData, 0, salt.length);
        System.arraycopy(iv, 0, encryptedData, salt.length, iv.length);
        System.arraycopy(ciphertext, 0, encryptedData, salt.length + iv.length, ciphertext.length);
        
        return Base64.getEncoder().encodeToString(encryptedData);
    }
    
    public static String decrypt(String encryptedData, String password) throws Exception {
        if (encryptedData == null || password == null) {
            throw new IllegalArgumentException("Encrypted data and password cannot be null");
        }
        
        try {
            byte[] decodedData = Base64.getDecoder().decode(encryptedData);
            
            byte[] salt = new byte[SALT_LENGTH];
            byte[] iv = new byte[GCM_IV_LENGTH];
            byte[] ciphertext = new byte[decodedData.length - SALT_LENGTH - GCM_IV_LENGTH];
            
            System.arraycopy(decodedData, 0, salt, 0, SALT_LENGTH);
            System.arraycopy(decodedData, SALT_LENGTH, iv, 0, GCM_IV_LENGTH);
            System.arraycopy(decodedData, SALT_LENGTH + GCM_IV_LENGTH, ciphertext, 0, ciphertext.length);
            
            SecretKey secretKey = deriveKeyFromPassword(password, salt);
            
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            GCMParameterSpec gcmSpec = new GCMParameterSpec(128, iv);
            cipher.init(Cipher.DECRYPT_MODE, secretKey, gcmSpec);
            
            byte[] plaintext = cipher.doFinal(ciphertext);
            return new String(plaintext, "UTF-8");
            
        } catch (Exception e) {
            throw new Exception("Decryption failed. Invalid password or corrupted data.", e);
        }
    }
    
    private static SecretKey deriveKeyFromPassword(String password, byte[] salt) throws Exception {
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(KEY_DERIVATION_ALGORITHM);
            KeySpec spec = new PBEKeySpec(password.toCharArray(), salt, PBKDF2_ITERATIONS, AES_KEY_LENGTH);
            SecretKey tempSecret = factory.generateSecret(spec);
            return new SecretKeySpec(tempSecret.getEncoded(), ALGORITHM);
        } catch (Exception e) {
            throw new Exception("Failed to derive key from password", e);
        }
    }
    
    private static byte[] generateRandomBytes(int length) {
        byte[] bytes = new byte[length];
        new SecureRandom().nextBytes(bytes);
        return bytes;
    }
    
    public static String generatePassword(int length, boolean includeSymbols) {
        String upperCase = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        String lowerCase = "abcdefghijklmnopqrstuvwxyz";
        String numbers = "0123456789";
        String symbols = "!@#$%^&*()_+-=[]{}|;:,.<>?";
        
        String characters = upperCase + lowerCase + numbers;
        if (includeSymbols) {
            characters += symbols;
        }
        
        SecureRandom random = new SecureRandom();
        StringBuilder password = new StringBuilder();
        
        password.append(upperCase.charAt(random.nextInt(upperCase.length())));
        password.append(lowerCase.charAt(random.nextInt(lowerCase.length())));
        password.append(numbers.charAt(random.nextInt(numbers.length())));
        
        if (includeSymbols && length > 3) {
            password.append(symbols.charAt(random.nextInt(symbols.length())));
        }
        
        for (int i = password.length(); i < length; i++) {
            password.append(characters.charAt(random.nextInt(characters.length())));
        }
        
        char[] passwordArray = password.toString().toCharArray();
        for (int i = passwordArray.length - 1; i > 0; i--) {
            int j = random.nextInt(i + 1);
            char temp = passwordArray[i];
            passwordArray[i] = passwordArray[j];
            passwordArray[j] = temp;
        }
        
        return new String(passwordArray);
    }
}
