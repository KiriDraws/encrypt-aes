import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.KeyGenerator;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;



class Tema {

    // Generate a key of size n (128, 192 and 256 bits)    
    public static SecretKey generateKey(int n) throws NoSuchAlgorithmException {
        KeyGenerator keyGenerator = KeyGenerator.getInstance("AES");
        keyGenerator.init(n);
        SecretKey key = keyGenerator.generateKey();
        return key;
    }

    // Generate an initialization vector
    public static IvParameterSpec generateIv() {
        byte[] iv = new byte[16];
        new SecureRandom().nextBytes(iv);
        return new IvParameterSpec(iv);
    }


    public static String encrypt(String algorithm, String input, SecretKey key, IvParameterSpec iv, Path output)
    throws NoSuchPaddingException, NoSuchAlgorithmException, InvalidAlgorithmParameterException, InvalidKeyException, BadPaddingException, IllegalBlockSizeException, IOException {
        
        // Timing start
        Instant inst1 = Instant.now();

        // Encrypt the given string and store it as an array of bytes
        Cipher cipher = Cipher.getInstance(algorithm);
        cipher.init(Cipher.ENCRYPT_MODE, key, iv);
        byte[] cipherText = cipher.doFinal(input.getBytes());
        
        //Timing end
        Instant inst2 = Instant.now();
        Files.writeString(output, "Encryption time: "+Duration.between(inst1, inst2).toString()+'\n', StandardOpenOption.APPEND);

        // Return the encrypted text as a string
        return Base64.getEncoder().encodeToString(cipherText);
    }

    public static String decrypt(String algorithm, String cipherText, SecretKey key, IvParameterSpec iv, Path output) 
    throws NoSuchPaddingException, NoSuchAlgorithmException, InvalidAlgorithmParameterException, InvalidKeyException, BadPaddingException, IllegalBlockSizeException, IOException {

        //Timing start
        Instant inst1 = Instant.now();

        // Decrypt the given cipher and store it as an array of bytes
        Cipher cipher = Cipher.getInstance(algorithm);
        cipher.init(Cipher.DECRYPT_MODE, key, iv);
        byte[] plainText = cipher.doFinal(Base64.getDecoder().decode(cipherText));
        
        //Timing end
        Instant inst2 = Instant.now();
        Files.writeString(output, "Decryption time: "+Duration.between(inst1, inst2).toString()+"\n\n", StandardOpenOption.APPEND);

        // Return the decrypted text as a string
        return new String(plainText);
    }

    // Hash function
    public static String hashMessage(String message)
        throws NoSuchAlgorithmException {
            final MessageDigest digest = MessageDigest.getInstance("SHA3-256");
            final byte[] hashBytes = digest.digest(message.getBytes(StandardCharsets.UTF_8));
            return bytesToHex(hashBytes);
        }
        
        // Convert an array of bytes into hexadecimal
        private static String bytesToHex(byte[] hash) {
            StringBuilder hexString = new StringBuilder(2 * hash.length);
            for (byte b : hash) {
                String hex = Integer.toHexString(0xff & b);
                if (hex.length() == 1) {
                    hexString.append('0');
                }
                hexString.append(hex);
            }
            return hexString.toString();
        }
    
        public static void main(String[] args) throws NoSuchAlgorithmException, InvalidKeyException, NoSuchPaddingException, InvalidAlgorithmParameterException, BadPaddingException, IllegalBlockSizeException, IOException {
    
            // Setup the files and their paths
            Path fileName = Path.of("text.txt");
            Path output = Path.of("timp.txt");
            Path studentFile = Path.of("student.txt");
            String input = Files.readString(fileName);
            String student = Files.readString(studentFile);
    
            // Generate the key and IV
            SecretKey key = generateKey(128);
            IvParameterSpec ivParameterSpec = generateIv();
            String algorithm = "AES/CBC/PKCS5Padding";
            
            // Store the encrypted text from the file and its decryption
            String cipherText = encrypt(algorithm, input, key, ivParameterSpec, output);
            String plainText = decrypt(algorithm, cipherText, key, ivParameterSpec, output);    
            
            System.out.println("a)\nEncrypted text:\n"+cipherText);
            System.out.println("Decrypted text:\n"+plainText);
            
            // Hash the student name
            String hashText = hashMessage(student);
            System.out.println("b)\nEncrypted text + hash:\n"+cipherText+hashText);
    }
}

