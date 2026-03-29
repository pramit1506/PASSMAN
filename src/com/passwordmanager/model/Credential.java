package com.passwordmanager.model;

import java.io.Serializable;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;

public class Credential implements Serializable {
    private static final long serialVersionUID = 1L;
    
    private String id;
    private String website;
    private String username;
    private String password;
    private String notes;
    private LocalDateTime createdDate;
    private LocalDateTime modifiedDate;
    
    public Credential() {
        this.createdDate = LocalDateTime.now();
        this.modifiedDate = LocalDateTime.now();
        this.id = generateId();
    }
    
    public Credential(String website, String username, String password, String notes) {
        this();
        this.website = website;
        this.username = username;
        this.password = password;
        this.notes = notes;
    }
    
    private String generateId() {
        return "CRED_" + System.currentTimeMillis() + "_" + (int)(Math.random() * 1000);
    }
    
    // Getters and Setters
    public String getId() { return id; }
    public void setId(String id) { this.id = id; }
    
    public String getWebsite() { return website; }
    public void setWebsite(String website) { 
        this.website = website; 
        updateModifiedDate(); 
    }
    
    public String getUsername() { return username; }
    public void setUsername(String username) { 
        this.username = username; 
        updateModifiedDate(); 
    }
    
    public String getPassword() { return password; }
    public void setPassword(String password) { 
        this.password = password; 
        updateModifiedDate(); 
    }
    
    public String getNotes() { return notes; }
    public void setNotes(String notes) { 
        this.notes = notes; 
        updateModifiedDate(); 
    }
    
    public LocalDateTime getCreatedDate() { return createdDate; }
    public void setCreatedDate(LocalDateTime createdDate) { this.createdDate = createdDate; }
    
    public LocalDateTime getModifiedDate() { return modifiedDate; }
    public void setModifiedDate(LocalDateTime modifiedDate) { this.modifiedDate = modifiedDate; }
    
    private void updateModifiedDate() {
        this.modifiedDate = LocalDateTime.now();
    }
    
    @Override
    public String toString() {
        DateTimeFormatter formatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
        return String.format(
            "ID: %s\n" +
            "Website: %s\n" +
            "Username: %s\n" +
            "Password: %s\n" +
            "Notes: %s\n" +
            "Created: %s\n" +
            "Modified: %s\n",
            id, website, username, password, 
            (notes != null && !notes.trim().isEmpty()) ? notes : "No notes",
            createdDate.format(formatter),
            modifiedDate.format(formatter)
        );
    }
    
    public String toSecureString() {
        DateTimeFormatter formatter = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
        return String.format(
            "ID: %s\n" +
            "Website: %s\n" +
            "Username: %s\n" +
            "Password: ****\n" +
            "Notes: %s\n" +
            "Created: %s\n" +
            "Modified: %s\n",
            id, website, username,
            (notes != null && !notes.trim().isEmpty()) ? notes : "No notes",
            createdDate.format(formatter),
            modifiedDate.format(formatter)
        );
    }
    
    @Override
    public boolean equals(Object obj) {
        if (this == obj) return true;
        if (obj == null || getClass() != obj.getClass()) return false;
        Credential that = (Credential) obj;
        return id != null && id.equals(that.id);
    }
    
    @Override
    public int hashCode() {
        return id != null ? id.hashCode() : 0;
    }
}
