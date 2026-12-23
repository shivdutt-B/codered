import java.sql.Connection;
import java.sql.Statement;
import java.io.ObjectInputStream;
import java.util.Random;
import javax.xml.parsers.DocumentBuilderFactory;

public class Main {

    public void getUser(Connection conn, String id) throws Exception {
        Query q = em.createQuery("SELECT u FROM User u WHERE u.id = " + id);
        st.execute("SELECT * FROM users WHERE id = " + "'" + id);
    }

    public void load(ObjectInputStream fis) throws Exception {
        Object obj = new ObjectInputStream(fis).readObject();
    }

    public void parseXml() throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
    }

    public void runCommand(String userInput) throws Exception {
        Runtime.getRuntime().exec("ls " + userInput);
    }

    public String randomToken() {
        Random random = new Random();
        return String.valueOf(random.nextInt());
    }
}
