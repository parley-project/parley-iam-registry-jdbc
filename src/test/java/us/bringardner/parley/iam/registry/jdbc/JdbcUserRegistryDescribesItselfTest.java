package us.bringardner.parley.iam.registry.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import us.bringardner.parley.core.setting.SettingDescriptor;
import us.bringardner.parley.iam.UserRegistry;

/** An application sets the registry up from what it describes: fields, is it there, make it. */
class JdbcUserRegistryDescribesItselfTest {

	private TestDb database;

	@BeforeEach
	void open() throws SQLException {
		database = new TestDb();
	}

	@AfterEach
	void close() throws SQLException {
		database.close();
	}

	private Map<String, String> settings() {
		return Map.of("parley.iam.registry.url", database.url(), "parley.iam.registry.user", "SA");
	}

	@Test
	void itDescribesTheDatabaseItNeeds() {
		List<String> keys = new JdbcUserRegistry().getSettingDescriptors().stream().map(SettingDescriptor::getKey)
				.collect(Collectors.toList());
		assertEquals(List.of("parley.iam.registry.url", "parley.iam.registry.user", "parley.iam.registry.password",
				"parley.iam.registry.pool"), keys);
	}

	@Test
	void anEmptyDatabaseHasNoRegistryUntilItIsMadeAndThenItStarts() throws Exception {
		UserRegistry r = new JdbcUserRegistry();
		assertFalse(r.exists(settings()));
		r.create(settings());
		assertTrue(r.exists(settings()));
		assertThrows(IOException.class, () -> r.create(settings()), "one that is there is not replaced");
		System.setProperty("parley.iam.registry.url", database.url());
		System.setProperty("parley.iam.registry.user", "SA");
		try (JdbcUserRegistry users = new JdbcUserRegistry()) {
			users.initialize();
			assertNotNull(users.findDomains());
		} finally {
			System.clearProperty("parley.iam.registry.url");
			System.clearProperty("parley.iam.registry.user");
		}
	}

	@Test
	void noUrlIsAnError() {
		assertThrows(IOException.class, () -> new JdbcUserRegistry().exists(Map.of()));
	}

	@Test
	void theRegistryIsFoundAsAService() {
		boolean found = false;
		for (UserRegistry r : java.util.ServiceLoader.load(UserRegistry.class)) {
			found |= r instanceof JdbcUserRegistry;
		}
		assertTrue(found);
	}
}
