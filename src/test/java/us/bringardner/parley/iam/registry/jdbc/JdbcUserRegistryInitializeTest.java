/**
 * <PRE>
 *
 * Copyright 2026 <A href="http://bringardner.us/tony">Tony Bringardner</A>
 *
 *
 *   Licensed under the Apache License, Version 2.0 (the "License");
 *   you may not use this file except in compliance with the License.
 *   You may obtain a copy of the License at
 *
 *       <A href="http://www.apache.org/licenses/LICENSE-2.0">http://www.apache.org/licenses/LICENSE-2.0</A>
 *
 *   Unless required by applicable law or agreed to in writing, software
 *   distributed under the License is distributed on an "AS IS" BASIS,
 *   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *   See the License for the specific language governing permissions and
 *   limitations under the License.
 *  </PRE>
 *
 *
 *	@author Tony Bringardner
 *
 *
 */
package us.bringardner.parley.iam.registry.jdbc;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.UUID;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import us.bringardner.parley.iam.PrincipalChanges;
import us.bringardner.parley.iam.UserRegistry;

/** A registry made with its no-argument constructor and started from the settings. */
class JdbcUserRegistryInitializeTest {

	private static final String PREFIX = "parley.test.jdbcreg";
	private static final String[] NAMES = { PREFIX + ".url", PREFIX + ".user", PREFIX + ".domain", "parley.iam.registry.url",
			"parley.iam.registry.user", "parley.iam.registry.domain" };

	private String url;
	private Connection con;

	@BeforeEach
	void open() throws SQLException {
		url = "jdbc:hsqldb:mem:init" + UUID.randomUUID().toString().replace("-", "");
		con = DriverManager.getConnection(url, "SA", "");
	}

	@AfterEach
	void close() throws SQLException {
		for (String n : NAMES) {
			System.clearProperty(n);
		}
		try (Statement st = con.createStatement()) {
			st.executeUpdate("SHUTDOWN");
		}
		con.close();
	}

	private void settings(String prefix) {
		System.setProperty(prefix + ".url", url);
		System.setProperty(prefix + ".user", "SA");
		System.setProperty(prefix + ".domain", "example.com");
	}

	private void makeDomain() throws SQLException {
		try (Statement st = con.createStatement()) {
			st.executeUpdate("INSERT INTO iam_domain (id, name, active_key, status_id) VALUES ('d1', 'Example.com', 'example.com', 1)");
			st.executeUpdate("INSERT INTO iam_domain_auth_mechanism (domain_id, mechanism) VALUES ('d1', 'scram-sha-256')");
		}
	}

	@Test
	void startsFromItsPrefixAndMakesItsTables() throws Exception {
		settings(PREFIX);
		JdbcUserRegistry first = new JdbcUserRegistry();
		IOException missing = assertThrows(IOException.class, () -> first.initialize(PREFIX), "no such domain yet");
		assertTrue(missing.getMessage().contains("example.com"), missing.getMessage());

		makeDomain(); // the tables were made by the first try
		try (JdbcUserRegistry users = new JdbcUserRegistry()) {
			users.initialize(PREFIX);
			users.apply(UserRegistry.SUPER_USER, new PrincipalChanges().createUser("Alice"));
			assertNotNull(users.findPrincipal("alice"));
		}
	}

	@Test
	void theSharedSettingsAreUsedWhenThePrefixHasNone() throws Exception {
		settings("parley.iam.registry");
		JdbcUserRegistry made = new JdbcUserRegistry();
		assertThrows(IOException.class, () -> made.initialize(PREFIX));
		makeDomain();
		try (JdbcUserRegistry users = new JdbcUserRegistry()) {
			users.initialize(PREFIX);
			users.apply(UserRegistry.SUPER_USER, new PrincipalChanges().createUser("bob"));
			assertNotNull(users.findPrincipal("bob"));
		}
		try (JdbcUserRegistry users = new JdbcUserRegistry()) {
			users.initialize(); // no prefix: the shared settings
			assertNotNull(users.findPrincipal("bob"), "the same database");
		}
	}

	@Test
	void aMissingSettingSaysWhichOne() {
		System.setProperty(PREFIX + ".domain", "example.com");
		IOException e = assertThrows(IOException.class, () -> new JdbcUserRegistry().initialize(PREFIX));
		assertTrue(e.getMessage().contains(PREFIX + ".url"), e.getMessage());
		System.clearProperty(PREFIX + ".domain");
		System.setProperty(PREFIX + ".url", url);
		e = assertThrows(IOException.class, () -> new JdbcUserRegistry().initialize(PREFIX));
		assertTrue(e.getMessage().contains(PREFIX + ".domain"), e.getMessage());
	}

	@Test
	void theFrameworkCanMakeItByClassName() throws Exception {
		settings(PREFIX);
		assertThrows(IOException.class, () -> new JdbcUserRegistry().initialize(PREFIX));
		makeDomain();
		UserRegistry users = (UserRegistry) Class.forName(JdbcUserRegistry.class.getName()).getDeclaredConstructor().newInstance();
		try {
			users.initialize(PREFIX);
			assertTrue(users.supports(us.bringardner.parley.iam.credential.ProofCredential.class, us.bringardner.parley.iam.StoredCredentialType.SCRAM_SHA_256), "started and reading its domain");
		} finally {
			users.close();
		}
	}
}
