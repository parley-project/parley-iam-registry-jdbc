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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.sql.SQLException;
import java.util.Arrays;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import us.bringardner.parley.iam.PrincipalChanges;
import us.bringardner.parley.iam.StoredCredentialType;
import us.bringardner.parley.iam.UserRegistry;
import us.bringardner.parley.iam.credential.PasswordCredential;
import us.bringardner.parley.iam.credential.ProofCredential;

/** A registry made with its no-argument constructor and started from the settings. */
class JdbcUserRegistryInitializeTest {

	private static final String PREFIX = "parley.test.jdbcreg";
	private static final String[] SETTINGS = { "url", "user", "domain", "mechanisms", "scramIterations" };

	private TestDb database;

	@BeforeEach
	void open() throws SQLException {
		database = new TestDb();
	}

	@AfterEach
	void close() throws SQLException {
		for (String name : SETTINGS) {
			System.clearProperty(PREFIX + "." + name);
			System.clearProperty("parley.iam.registry." + name);
		}
		database.close();
	}

	private void settings(String prefix) {
		System.setProperty(prefix + ".url", database.url());
		System.setProperty(prefix + ".user", "SA");
		System.setProperty(prefix + ".domain", "example.com");
	}

	@Test
	void startsFromItsPrefixAndMakesItsTables() throws Exception {
		settings(PREFIX);
		try (JdbcUserRegistry users = new JdbcUserRegistry()) {
			users.initialize(PREFIX);
			assertEquals("example.com", users.getDefaultDomain());
			assertTrue(users.apply(UserRegistry.SUPER_USER, new PrincipalChanges().createDomain("example.com").createUser("Alice")));
			assertNotNull(users.findPrincipal("alice"));
			assertEquals(1, database.count("SELECT COUNT(*) FROM iam_schema_version"));
		}
		try (JdbcUserRegistry again = new JdbcUserRegistry()) {
			again.initialize(PREFIX);
			assertNotNull(again.findPrincipal("alice@example.com"), "the same database, its tables already there");
		}
	}

	@Test
	void theSharedSettingsAreUsedWhenThePrefixHasNone() throws Exception {
		settings("parley.iam.registry");
		try (JdbcUserRegistry users = new JdbcUserRegistry()) {
			users.initialize(PREFIX);
			assertTrue(users.apply(UserRegistry.SUPER_USER, new PrincipalChanges().createDomain("example.com").createUser("bob")));
		}
		try (JdbcUserRegistry users = new JdbcUserRegistry()) {
			users.initialize(); // no prefix: the shared settings
			assertNotNull(users.findPrincipal("bob"), "the same database");
		}
	}

	@Test
	void theDefaultDomainIsOptional() throws Exception {
		System.setProperty(PREFIX + ".url", database.url());
		System.setProperty(PREFIX + ".user", "SA");
		try (JdbcUserRegistry users = new JdbcUserRegistry()) {
			users.initialize(PREFIX);
			assertNull(users.getDefaultDomain());
			assertTrue(users.apply(UserRegistry.SUPER_USER, new PrincipalChanges().createDomain("example.com").createUser("bob@example.com")));
			assertNotNull(users.findPrincipal("bob@example.com"));
		}
	}

	@Test
	void aNewDomainGetsTheMechanismsTheSettingNames() throws Exception {
		settings(PREFIX);
		System.setProperty(PREFIX + ".mechanisms", "scram-sha-256, plain");
		try (JdbcUserRegistry users = new JdbcUserRegistry()) {
			users.initialize(PREFIX);
			assertEquals(Arrays.asList("scram-sha-256", "plain"), users.getMechanisms());
			assertTrue(users.apply(UserRegistry.SUPER_USER, new PrincipalChanges().createDomain("example.com")));
			assertEquals(2, database.count("SELECT COUNT(*) FROM iam_domain_auth_mechanism"));
			assertTrue(users.supports(PasswordCredential.class, null));
		}
	}

	@Test
	void aMissingUrlSaysWhichSettingIsMissing() {
		System.setProperty(PREFIX + ".domain", "example.com");
		IOException e = assertThrows(IOException.class, () -> new JdbcUserRegistry().initialize(PREFIX));
		assertTrue(e.getMessage().contains(PREFIX + ".url"), e.getMessage());
	}

	@Test
	void tooFewIterationsAreRefused() {
		settings(PREFIX);
		System.setProperty(PREFIX + ".scramIterations", "10");
		IOException e = assertThrows(IOException.class, () -> new JdbcUserRegistry().initialize(PREFIX));
		assertTrue(e.getMessage().contains(PREFIX + ".scramIterations"), e.getMessage());
		System.setProperty(PREFIX + ".scramIterations", "many");
		e = assertThrows(IOException.class, () -> new JdbcUserRegistry().initialize(PREFIX));
		assertTrue(e.getMessage().contains("not a number"), e.getMessage());
	}

	@Test
	void aRegistryThatWasNotStartedSaysSo() {
		assertThrows(IllegalStateException.class, () -> new JdbcUserRegistry().findPrincipal("alice"));
	}

	@Test
	void theFrameworkCanMakeItByClassName() throws Exception {
		settings(PREFIX);
		UserRegistry users = (UserRegistry) Class.forName(JdbcUserRegistry.class.getName()).getDeclaredConstructor().newInstance();
		try {
			users.initialize(PREFIX);
			assertTrue(users.supports(ProofCredential.class, StoredCredentialType.SCRAM_SHA_256), "started and ready");
		} finally {
			users.close();
		}
	}
}
