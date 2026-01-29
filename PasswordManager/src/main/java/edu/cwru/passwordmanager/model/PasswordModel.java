package edu.cwru.passwordmanager.model;

import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import java.util.*;
import javax.crypto.*;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import java.util.Base64;


public class PasswordModel {
    private ObservableList<Password> passwords = FXCollections.observableArrayList();

    // !!! DO NOT CHANGE - VERY IMPORTANT FOR GRADING !!!
    static private File passwordFile = new File("passwords.txt");

    static private String separator = "\t";

    static private String passwordFilePassword = "";
    static private byte [] passwordFileKey;
    static private byte [] passwordFileSalt;

    // TODO: You can set this to whatever you like to verify that the password the user entered is correct
    private static String verifyString = "cookies";

    //helper method to generate salt for making encryption key for master password
    private static byte[] generateSalt() {
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        return salt;
    }

    //helper method to derive key (byte array using pbkdf2) from user pw + salt
    private static byte[] deriveKey(String password, byte[] salt) {
        try {
            KeySpec spec = new PBEKeySpec(password.toCharArray(), salt, 600_000, 256);
            //use pbkdf2
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            SecretKey privateKey = factory.generateSecret(spec);
            //AES
            return privateKey.getEncoded();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    //helper method that encrypts string & encodes in base64 to save
    private static String encryptString(byte[] keyBytes, String plaintext) {
        try {
            Cipher cipher = Cipher.getInstance("AES");
            SecretKeySpec key = new SecretKeySpec(keyBytes, "AES");
            cipher.init(Cipher.ENCRYPT_MODE, key);
            byte[] out = cipher.doFinal(plaintext.getBytes());
            return Base64.getEncoder().encodeToString(out);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    //helper method that turns base64 -> bytes -> decrypt to text
    private static String decryptString(byte[] keyBytes, String b64Cipher) throws Exception {
        Cipher cipher = Cipher.getInstance("AES");
        SecretKeySpec key = new SecretKeySpec(keyBytes, "AES");
        cipher.init(Cipher.DECRYPT_MODE, key);
        byte[] enc = Base64.getDecoder().decode(b64Cipher);
        byte[] pt = cipher.doFinal(enc);
        return new String(pt);
    }

    //helper method that reads from file easily, return string list of file contents
    private static List<String> loadFile(File f) {
        List<String> lines = new ArrayList<>();
        if (!f.exists()) {
            return lines;
        }
        try (BufferedReader br = new BufferedReader(new FileReader(f))) {
            String line;
            while ((line = br.readLine()) != null) {
                lines.add(line);
            }
        }
        catch (IOException e) {
            //
        }
        return lines;
    }

    //helper method that writes new list into file nad overwrite whatever was there
    private static void saveFile(File f, List<String> lines) {
        try (BufferedWriter bw = new BufferedWriter(new FileWriter(f, false))) {
            for (int i = 0; i < lines.size(); i++) {
                String s = lines.get(i);
                bw.write(s);
                bw.newLine();
            }
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }


    // ADDED: load passwords logic!!

    private void loadPasswords() {
        if (!passwordFile.exists()) {
            return;
        }
        List<String> lines = loadFile(passwordFile);
        //only the master pw
        if (lines.size() <= 1) {
            return;
        }

        for (int i = 1; i < lines.size(); i++) {
            String line = lines.get(i);
            if (line.trim().isEmpty()) {
                continue;
            }
            String[] parts = line.split(separator, 2);
            if (parts.length < 2) {
                continue;
            }
            String label = parts[0];
            String enc = parts[1];
            try {
                String pwd = decryptString(passwordFileKey, enc);
                passwords.add(new Password(label, pwd));
            } catch (Exception e) {
                //
            }
        }
    }

    public PasswordModel() {
        loadPasswords();
    }

    static public boolean passwordFileExists() {
        return passwordFile.exists();
    }

    // intialize password file
    static public void initializePasswordFile(String password) throws IOException {
        //make salt
        passwordFileSalt = generateSalt();
        //make key
        passwordFileKey  = deriveKey(password, passwordFileSalt);

        // make token use "cookies" and master password key
        //makes sure it decrypts to cookies when correct master password entered
        String passwordFilePassword = encryptString(passwordFileKey, verifyString);

        // salt -> text
        String salt = Base64.getEncoder().encodeToString(passwordFileSalt);

        // WRITE HEADER (false = overwrite, write salt(tab)passwordFilePassword
        try (BufferedWriter bw = new BufferedWriter(new FileWriter(passwordFile, false))) {
            bw.write(salt + separator + passwordFilePassword);
            bw.newLine();
        }
    }


    // verify password
    static public boolean verifyPassword(String password) {
        try {
            List<String> lines = loadFile(passwordFile);
            if (lines.isEmpty()) {
                return false;
            }

            // split the header from password file between token and salt
            String[] pwheader = lines.get(0).split(separator, 2);
            if (pwheader.length < 2) {
                //has to have both token and salt
                return false;
            }
            //decode salt from base64 -> bytes
            passwordFileSalt = Base64.getDecoder().decode(pwheader[0]);
            //make same AES key using pbkdf2
            passwordFileKey  = deriveKey(password, passwordFileSalt);

            String tokenPlain = decryptString(passwordFileKey, pwheader[1]);
            //make sure matches "cookies" which means right PW was entered
            return verifyString.equals(tokenPlain);
        } catch (Exception e) {
            //  password is wrong
            return false;
        }
    }

    public ObservableList<Password> getPasswords() {
        return passwords;
    }

    // delete password
    public void deletePassword(int index) {
        //find and get rid of it on the UI side
        Password target = passwords.get(index);
        passwords.remove(index);

        List<String> lines = loadFile(passwordFile);
        if (lines.isEmpty()) {
            return;
        }
        String header = lines.get(0);
        List<String> out = new ArrayList<>();
        out.add(header);

        //keep all the lines (plus header) that aren't the one getting deleted and save to pwf
        for (int i = 1; i < lines.size(); i++) {
            String[] p = lines.get(i).split(separator, 2);
            if (p.length < 2) continue;
            String label = p[0];
            if (!label.equals(target.getLabel())) out.add(lines.get(i));
        }
        saveFile(passwordFile, out);
    }

    // update password
    public void updatePassword(Password password, int index) {
        //find and change it on the UI side
        Password old = passwords.get(index);
        passwords.set(index, password);

        List<String> lines = loadFile(passwordFile);
        if (lines.isEmpty()) {
            return;
        }
        String header = lines.get(0);
        List<String> out = new ArrayList<>();
        out.add(header);

        //new base64 text to store
        String newEnc = encryptString(passwordFileKey, password.getPassword());
        //keep all the lines (plus header) and replace old w/ new
        for (int i = 1; i < lines.size(); i++) {
            String[] p = lines.get(i).split(separator, 2);
            if (p.length < 2) continue;
            String label = p[0];
            if (label.equals(old.getLabel())) {
                //replace old with new
                out.add(password.getLabel() + separator + newEnc);
            } else {
                out.add(lines.get(i));
            }
        }
        saveFile(passwordFile, out);
    }

    // add password
    public void addPassword(Password password) {
        //add on UI side
        passwords.add(password);

        //new password to add
        String enc = encryptString(passwordFileKey, password.getPassword());
        try (BufferedWriter bw = new BufferedWriter(new FileWriter(passwordFile, true))) {
            bw.write(password.getLabel() + separator + enc);
            bw.newLine();
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    // TODO: Tip: Break down each piece into individual methods, for example: generateSalt(), encryptPassword, generateKey(), saveFile, etc ...
    // TODO: Use these functions above, and it will make it easier! Once you know encryption, decryption, etc works, you just need to tie them in
}
