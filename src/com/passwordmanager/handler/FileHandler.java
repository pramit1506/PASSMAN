package com.passwordmanager.handler;

import com.passwordmanager.model.Credential;
import com.passwordmanager.util.EncryptionUtil;
import java.io.*;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.List;
import java.util.Base64;

public class FileHandler {
    
    private static final String DATA_DIR = "data";
    private static final String DATA_FILE = DATA_DIR + "/credentials.dat";
    private static final String BACKUP_FILE = DATA_DIR + "/credentials.backup";
    
    static {
        try {
            Files.createDirectories(Paths.get(DATA_DIR));
        } catch (IOException e) {
            System.err.println("Failed to create data directory: " + e.getMessage());
        }
    }
    
    public static void saveCredentials(List<Credential> credentials, String masterPassword) throws Exception {
        try {
            createBackup();
            
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            ObjectOutputStream oos = new ObjectOutputStream(bos);
            oos.writeObject(credentials);
            oos.close();
            
            String serializedData = Base64.getEncoder().encodeToString(bos.toByteArray());
            String encryptedData = EncryptionUtil.encrypt(serializedData, masterPassword);
            
            try (PrintWriter writer = new PrintWriter(new FileWriter(DATA_FILE))) {
                writer.println(encryptedData);
            }
            
            System.out.println("[✓] Credentials saved successfully to secure storage.");
            
        } catch (Exception e) {
            restoreFromBackup();
            throw new Exception("Failed to save credentials: " + e.getMessage(), e);
        }
    }
    
    @SuppressWarnings("unchecked")
    public static List<Credential> loadCredentials(String masterPassword) throws Exception {
        File file = new File(DATA_FILE);
        if (!file.exists()) {
            return new ArrayList<>();
        }
        
        try (BufferedReader reader = new BufferedReader(new FileReader(file))) {
            String encryptedData = reader.readLine();
            if (encryptedData == null || encryptedData.trim().isEmpty()) {
                return new ArrayList<>();
            }
            
            String serializedData = EncryptionUtil.decrypt(encryptedData.trim(), masterPassword);
            byte[] data = Base64.getDecoder().decode(serializedData);
            
            ByteArrayInputStream bis = new ByteArrayInputStream(data);
            ObjectInputStream ois = new ObjectInputStream(bis);
            List<Credential> credentials = (List<Credential>) ois.readObject();
            ois.close();
            
            return credentials != null ? credentials : new ArrayList<>();
            
        } catch (Exception e) {
            throw new Exception("Failed to load credentials. Verify master password.", e);
        }
    }
    
    private static void createBackup() {
        File dataFile = new File(DATA_FILE);
        if (dataFile.exists()) {
            try {
                Files.copy(Paths.get(DATA_FILE), Paths.get(BACKUP_FILE), 
                          StandardCopyOption.REPLACE_EXISTING);
            } catch (IOException e) {
                System.err.println("Warning: Failed to create backup - " + e.getMessage());
            }
        }
    }
    
    private static void restoreFromBackup() {
        File backupFile = new File(BACKUP_FILE);
        if (backupFile.exists()) {
            try {
                Files.copy(Paths.get(BACKUP_FILE), Paths.get(DATA_FILE), 
                          StandardCopyOption.REPLACE_EXISTING);
                System.out.println("[✓] Data restored from backup.");
            } catch (IOException e) {
                System.err.println("Failed to restore from backup: " + e.getMessage());
            }
        }
    }
    
    public static void exportCredentials(List<Credential> credentials, String masterPassword, String exportPath) throws Exception {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            ObjectOutputStream oos = new ObjectOutputStream(bos);
            oos.writeObject(credentials);
            oos.close();
            
            String serializedData = Base64.getEncoder().encodeToString(bos.toByteArray());
            String encryptedData = EncryptionUtil.encrypt(serializedData, masterPassword);
            
            try (PrintWriter writer = new PrintWriter(new FileWriter(exportPath))) {
                writer.println("# Secure Password Manager Export");
                writer.println("# Generated: " + java.time.LocalDateTime.now());
                writer.println("# Total credentials: " + credentials.size());
                writer.println(encryptedData);
            }
            
        } catch (Exception e) {
            throw new Exception("Export failed: " + e.getMessage(), e);
        }
    }
    
    @SuppressWarnings("unchecked")
    public static List<Credential> importCredentials(String importPath, String masterPassword) throws Exception {
        try (BufferedReader reader = new BufferedReader(new FileReader(importPath))) {
            String line;
            String encryptedData = null;
            // Skip header/comment lines starting with #
            while ((line = reader.readLine()) != null) {
                if (!line.startsWith("#") && !line.trim().isEmpty()) {
                    encryptedData = line.trim();
                    break;
                }
            }
            if (encryptedData == null) {
                throw new Exception("Invalid import file format");
            }
            String serializedData = EncryptionUtil.decrypt(encryptedData, masterPassword);
            byte[] data = Base64.getDecoder().decode(serializedData);
            ByteArrayInputStream bis = new ByteArrayInputStream(data);
            ObjectInputStream ois = new ObjectInputStream(bis);
            List<Credential> credentials = (List<Credential>) ois.readObject();
            ois.close();
            return credentials != null ? credentials : new ArrayList<>();
        } catch (Exception e) {
            throw new Exception("Import failed: " + e.getMessage(), e);
        }
    }
    
    public static boolean dataFileExists() {
        return new File(DATA_FILE).exists();
    }
    
    public static long getDataFileSize() {
        File file = new File(DATA_FILE);
        return file.exists() ? file.length() : -1;
    }
    
    public static void secureDelete() throws Exception {
        try {
            Files.deleteIfExists(Paths.get(DATA_FILE));
            Files.deleteIfExists(Paths.get(BACKUP_FILE));
        } catch (IOException e) {
            throw new Exception("Failed to delete data files: " + e.getMessage(), e);
        }
    }
}
