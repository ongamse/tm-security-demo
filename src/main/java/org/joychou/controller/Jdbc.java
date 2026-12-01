package org.joychou.controller;

import lombok.extern.slf4j.Slf4j;
import org.joychou.security.SecurityUtil;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;
import java.sql.DriverManager;

/**
 * Jdbc Attack @2023.04
 */
@Slf4j
@RestController
@RequestMapping("/jdbc")
public class Jdbc {

    /**
     * <a href="https://github.com/JoyChou93/java-sec-code/wiki/CVE-2022-21724">CVE-2022-21724</a>
     */
    @RequestMapping("/postgresql")
    public void postgresql(String jdbcUrlBase64) throws Exception{
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        log.info(jdbcUrl);
        checkJdbcHost(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }

    @RequestMapping("/db2")
    public void db2(String jdbcUrlBase64) throws Exception{
        Class.forName("com.ibm.db2.jcc.DB2Driver");
        byte[] b = java.util.Base64.getDecoder().decode(jdbcUrlBase64);
        String jdbcUrl = new String(b);
        log.info(jdbcUrl);
        checkJdbcHost(jdbcUrl);
        DriverManager.getConnection(jdbcUrl);
    }

    /**
     * Reject jdbc urls without a single parsable host, or whose host resolves to an internal address.
     */
    private static void checkJdbcHost(String jdbcUrl) throws Exception {
        if (jdbcUrl == null || !jdbcUrl.startsWith("jdbc:")) {
            throw new IllegalArgumentException("[-] SSRF check failed");
        }
        URI uri = new URI(jdbcUrl.substring("jdbc:".length()));
        String host = uri.getHost();
        if (host == null || host.isEmpty() || !SecurityUtil.checkSSRFWithoutRedirect("http://" + host + "/")) {
            throw new IllegalArgumentException("[-] SSRF check failed");
        }
    }
}
