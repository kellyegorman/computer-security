import javax.crypto.*;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.util.Base64;
import java.util.Scanner;

//CSDS 344 lecture notes: 9/9
// key: CaseWesternReser

public class Main {
    public static void main(String[] args) throws NoSuchPaddingException, NoSuchAlgorithmException, InvalidKeyException, IllegalBlockSizeException, BadPaddingException, InvalidKeySpecException {
        String saltString = "OJ3+hdJcHeiPUtVJeM3rUg==";
        Scanner scanner = new Scanner(System.in);

        SecureRandom random = new SecureRandom();
        byte[] salt = new byte[16];
//        random.nextBytes(salt);
//        salt = Base64.getEncoder().encodeToString(salt);
        salt = Base64.getDecoder().decode(saltString.getBytes());
//        String someString = new String(salt);

        System.out.print("Enter the key: ");
        String keyString = scanner.nextLine();

        //Generate the key
        KeySpec spec = new PBEKeySpec(keyString.toCharArray(), salt,600000, 256);
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        SecretKey privateKey = factory.generateSecret(spec);

        byte[] encoded =  privateKey.getEncoded();

        System.out.print("Do you want to encrypt or decrypt? (e|d): ");
        String option = scanner.nextLine();

        Cipher cipher = Cipher.getInstance("AES");
        SecretKeySpec key = new SecretKeySpec(encoded, "AES");

        if (option.equals("d")) {
            System.out.print("Enter message to decrypt: ");

            String message = scanner.nextLine();
            cipher.init(Cipher.DECRYPT_MODE, key);
            byte[] encryptedData = Base64.getDecoder().decode(message.getBytes());
            byte[] decryptedData = cipher.doFinal(encryptedData);
            String messageString = new String(decryptedData);
            System.out.println(messageString);
//            int x = 1;
//            System.out.println("Decrypting");
        }
        else if (option.equals("e")) {
            System.out.print("Enter message to encrypt: ");
            String message = scanner.nextLine();
            cipher.init(Cipher.ENCRYPT_MODE, key);

            byte [] encryptedData = cipher.doFinal(message.getBytes());

            String messageString = new String(Base64.getEncoder().encode(encryptedData));
            System.out.println(messageString);
            int x = 1;
        }
        else {
            System.err.println("Bad choice.");
            System.exit(1);
        }
    }
}