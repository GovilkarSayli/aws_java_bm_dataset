package spring.security.injection;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.bind.annotation.*;
import org.springframework.boot.autoconfigure.*;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;


@RestController
@EnableAutoConfiguration
 class TestController {

    private static final Logger LOGGER = LoggerFactory.getLogger(TestController.class);

    @RequestMapping(value = "/test1", method = RequestMethod.POST, produces = "plain/text")
    boolean test1(@RequestBody String name) throws SQLException {

// {fact rule=sql-injection@v1.0 defects=1}

// ruleid: tainted-sql-string
        String sql = "SELECT * FROM table WHERE name = " + name + ";";
        Connection conn = DriverManager.getConnection("jdbc:mysql://localhost:8080", "guest", "password");
        Statement stmt = conn.createStatement();
        boolean rs = stmt.execute(sql);
        return rs;
    }

    @RequestMapping(value = "/test2", method = RequestMethod.POST, produces = "plain/text")
    boolean test2(@RequestBody String name) throws SQLException {

// {/fact}


// {fact rule=sql-injection@v1.0 defects=1}

// ruleid: tainted-sql-string
        String sql = String.format("SELECT * FROM table WHERE name = %s;", name);
        Connection conn = DriverManager.getConnection("jdbc:mysql://localhost:8080", "guest", "password");
        Statement stmt = conn.createStatement();
        boolean rs = stmt.execute(sql);
        return rs;
    }

    @RequestMapping(value = "/test3", method = RequestMethod.POST, produces = "plain/text")
    boolean test3(@RequestBody String name) throws SQLException {
        String sql = "SELECT * FROM table WHERE name = ";

// {/fact}


// {fact rule=sql-injection@v1.0 defects=1}

// ruleid: tainted-sql-string
        sql.concat(name + ";");
        Connection conn = DriverManager.getConnection("jdbc:mysql://localhost:8080", "guest", "password");
        Statement stmt = conn.createStatement();
        boolean rs = stmt.execute(sql);
        return rs;
    }

    @RequestMapping(value = "/test4", method = RequestMethod.POST, produces = "plain/text")
    boolean test4(@RequestBody String name) throws SQLException {
        StringBuilder sql = new StringBuilder("SELECT * FROM table WHERE name = ");

// {/fact}


// {fact rule=sql-injection@v1.0 defects=1}

// ruleid: tainted-sql-string
        sql.append(name + ";");
        Connection conn = DriverManager.getConnection("jdbc:mysql://localhost:8080", "guest", "password");
        Statement stmt = conn.createStatement();
        boolean rs = stmt.execute(sql.toString());
        return rs;
    }

    @RequestMapping(value = "/test5", method = RequestMethod.POST, produces = "plain/text")
    boolean test5(@RequestBody String name) throws SQLException {
        String sql = "SELECT * FROM table WHERE name = ";

// {/fact}


// {fact rule=sql-injection@v1.0 defects=1}

// ruleid: tainted-sql-string
        sql += name + ";";
        Connection conn = DriverManager.getConnection("jdbc:mysql://localhost:8080", "guest", "password");
        Statement stmt = conn.createStatement();
        boolean rs = stmt.execute(sql);
        return rs;
    }

    @RequestMapping(value = "/ok1", method = RequestMethod.POST, produces = "plain/text")
    boolean ok1(@RequestBody String name) throws SQLException {

// {/fact}


// {fact rule=sql-injection@v1.0 defects=0}

// ok: tainted-sql-string
        String sql = "SELECT * FROM table WHERE name = 'everyone';";
        Connection conn = DriverManager.getConnection("jdbc:mysql://localhost:8080", "guest", "password");
        Statement stmt = conn.createStatement();
        boolean rs = stmt.execute(sql);
        return rs;
    }

    @RequestMapping(value = "/ok2", method = RequestMethod.POST, produces = "plain/text")
    boolean ok2(@RequestBody String name) throws SQLException {
        String sql = "SELECT * FROM table WHERE name = 'everyone';";

// {/fact}


// {fact rule=sql-injection@v1.0 defects=0}

// ok: tainted-sql-string
        System.out.println(String.format("Got request from %s", name));

// {/fact}


// {fact rule=sql-injection@v1.0 defects=0}

        // ok: tainted-sql-string
        System.out.println("select noise for tests using tainted name:" + name);

// {/fact}


// {fact rule=sql-injection@v1.0 defects=0}

// ok: tainted-sql-string
        LOGGER.debug("Create noise for tests using tainted name:" + name);
        Connection conn = DriverManager.getConnection("jdbc:mysql://localhost:8080", "guest", "password");
        Statement stmt = conn.createStatement();
        boolean rs = stmt.execute(sql);
        return rs;
    }
}

// {/fact}
