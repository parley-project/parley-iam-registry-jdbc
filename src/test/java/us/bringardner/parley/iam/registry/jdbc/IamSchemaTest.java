package us.bringardner.parley.iam.registry.jdbc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.UUID;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import us.bringardner.parley.jdbc.schema.InstallReport;
import us.bringardner.parley.jdbc.schema.SchemaMissingException;

/**
 * Makes the registry's schema and tries what the database itself has to refuse. Runs on HSQLDB;
 * -Dparley.iam.test.url=... (and .user, .password, with the driver on the class path) runs it on
 * another empty database instead.
 */
class IamSchemaTest {

	private Connection con;
	private final boolean external = System.getProperty("parley.iam.test.url") != null;

	@BeforeEach
	void open() throws SQLException, IOException {
		if (external) {
			con = DriverManager.getConnection(System.getProperty("parley.iam.test.url"),
					System.getProperty("parley.iam.test.user", ""), System.getProperty("parley.iam.test.password", ""));
			dropEverything();
		} else {
			con = DriverManager.getConnection("jdbc:hsqldb:mem:iam" + UUID.randomUUID().toString().replace("-", ""), "SA", "");
		}
	}

	@AfterEach
	void close() throws SQLException {
		con.close();
	}

	private void update(String sql) throws SQLException {
		try (Statement st = con.createStatement()) {
			st.executeUpdate(sql);
		}
	}

	private int count(String sql) throws SQLException {
		try (Statement st = con.createStatement(); ResultSet rs = st.executeQuery(sql)) {
			rs.next();
			return rs.getInt(1);
		}
	}

	private void refused(String why, String sql) {
		assertThrows(SQLException.class, () -> update(sql), why);
	}

	private static String entity(String id, String domain, String kind, String name, String activeKey, int status) {
		return "INSERT INTO iam_entity (id, domain_id, kind, name, name_key, active_key, status_id) VALUES ('" + id + "', '"
				+ domain + "', '" + kind + "', '" + name + "', '" + name.toLowerCase() + "', "
				+ (activeKey == null ? "NULL" : "'" + activeKey + "'") + ", " + status + ")";
	}

	/** On a database that outlives a test: remove what an earlier test made, children before parents. */
	private void dropEverything() {
		String[] drops = { "VIEW iam_active_entity", "TABLE iam_grant", "TABLE iam_attribute", "TABLE iam_credential",
				"TABLE iam_membership", "TABLE iam_entity", "TABLE iam_domain_auth_mechanism", "TABLE iam_domain",
				"TABLE iam_status", "TABLE iam_schema_version" };
		for (String d : drops) {
			try {
				update("DROP " + d);
			} catch (SQLException e) {
				// not there
			}
		}
	}

	@Test
	void createsTheSchemaTheStartingStatusesAndTheVersion() throws SQLException, IOException {
		InstallReport report = IamSchema.install(con, true);
		assertTrue(report.isChanged());
		assertEquals(5, count("SELECT COUNT(*) FROM iam_status"));
		assertEquals(1, count("SELECT COUNT(*) FROM iam_status WHERE name = 'active' AND id = 1"));
		assertEquals(1, count("SELECT COUNT(*) FROM iam_schema_version WHERE version = 1"));
		assertEquals(0, count("SELECT COUNT(*) FROM iam_active_entity"));
	}

	@Test
	void runsAgainWithNothingToDoAndChecksWithoutChanging() throws SQLException, IOException {
		IamSchema.install(con, true);
		InstallReport second = IamSchema.install(con, true);
		assertFalse(second.isChanged());
		assertFalse(IamSchema.install(con, false).isChanged());
	}

	@Test
	void checkingAnEmptyDatabaseSaysWhatIsMissing() throws SQLException, IOException {
		SchemaMissingException e = assertThrows(SchemaMissingException.class, () -> IamSchema.install(con, false));
		assertTrue(e.getMissing().contains("iam_entity"));
		assertEquals("iam_schema_version_1", e.getMissing().get(e.getMissing().size() - 1));
	}

	@Test
	void finishesASchemaThatStoppedHalfway() throws SQLException, IOException {
		IamSchema.install(con, true);
		update("DROP VIEW iam_active_entity");
		update("DROP TABLE iam_grant");
		update("DELETE FROM iam_schema_version");
		update("DELETE FROM iam_status WHERE name = 'pending'");
		InstallReport report = IamSchema.install(con, true);
		assertEquals(java.util.Arrays.asList("iam_grant", "iam_active_entity", "iam_status_pending", "iam_schema_version_1"),
				report.getRan());
		assertEquals(5, count("SELECT COUNT(*) FROM iam_status"));
	}

	@Test
	void namesAreUniqueOnlyAmongRecordsThatAreNotDeleted() throws SQLException, IOException {
		IamSchema.install(con, true);
		update("INSERT INTO iam_domain (id, name, active_key, status_id) VALUES ('d1', 'Example.com', 'example.com', 1)");
		refused("a second active domain with the name", "INSERT INTO iam_domain (id, name, active_key, status_id) VALUES ('d2', 'EXAMPLE.com', 'example.com', 1)");
		update("INSERT INTO iam_domain (id, name, active_key, status_id) VALUES ('d3', 'old.com', NULL, 3)");
		update("INSERT INTO iam_domain (id, name, active_key, status_id) VALUES ('d4', 'old.com', NULL, 3)");

		update(entity("u1", "d1", "user", "Alice", "alice", 1));
		refused("a group with a user's name", entity("g0", "d1", "group", "alice", "alice", 1));
		update(entity("u2", "d1", "user", "Alice", null, 3));
		update(entity("u3", "d1", "user", "Alice", null, 3));
		update("INSERT INTO iam_domain (id, name, active_key, status_id) VALUES ('d5', 'other.org', 'other.org', 1)");
		update(entity("u4", "d5", "user", "Alice", "alice", 1));
	}

	@Test
	void theDatabaseRefusesWhatTheModelForbids() throws SQLException, IOException {
		IamSchema.install(con, true);
		update("INSERT INTO iam_domain (id, name, active_key, status_id) VALUES ('d1', 'example.com', 'example.com', 1)");
		update("INSERT INTO iam_domain (id, name, active_key, status_id) VALUES ('d2', 'other.org', 'other.org', 1)");
		update(entity("u1", "d1", "user", "Alice", "alice", 1));
		update(entity("g1", "d1", "group", "staff", "staff", 1));
		update(entity("u9", "d2", "user", "Bob", "bob", 1));

		refused("a kind that is neither user nor group", entity("x1", "d1", "robot", "r", "r", 1));
		refused("a status that does not exist", entity("x2", "d1", "user", "x", "x", 99));
		refused("an entity in a domain that does not exist", entity("x3", "nope", "user", "x", "x", 1));

		update("INSERT INTO iam_membership (domain_id, user_id, group_id) VALUES ('d1', 'u1', 'g1')");
		refused("a group as the user", "INSERT INTO iam_membership (domain_id, user_id, group_id) VALUES ('d1', 'g1', 'g1')");
		refused("a user as the group", "INSERT INTO iam_membership (domain_id, user_id, group_id) VALUES ('d1', 'u1', 'u1')");
		refused("a member from another domain", "INSERT INTO iam_membership (domain_id, user_id, group_id) VALUES ('d1', 'u9', 'g1')");

		update("INSERT INTO iam_credential (id, user_id, credential_type, credential_value, created) VALUES ('c1', 'u1', 'password', 'hash', CURRENT_TIMESTAMP)");
		refused("a credential on a group", "INSERT INTO iam_credential (id, user_id, credential_type, credential_value, created) VALUES ('c2', 'g1', 'password', 'hash', CURRENT_TIMESTAMP)");

		update("INSERT INTO iam_attribute (entity_id, name, attribute_value) VALUES ('u1', 'primary_group', 'g1')");
		update("INSERT INTO iam_grant (entity_id, permission) VALUES ('g1', 'mail.admin')");
		update("INSERT INTO iam_domain_auth_mechanism (domain_id, mechanism) VALUES ('d1', 'scram-sha-256')");
		refused("a grant to an entity that does not exist", "INSERT INTO iam_grant (entity_id, permission) VALUES ('nope', 'mail.admin')");
	}

	@Test
	void theViewHidesWhatIsNotActiveAndEverythingOfAnInactiveDomain() throws SQLException, IOException {
		IamSchema.install(con, true);
		update("INSERT INTO iam_domain (id, name, active_key, status_id) VALUES ('d1', 'example.com', 'example.com', 1)");
		update(entity("u1", "d1", "user", "Alice", "alice", 1));
		update(entity("u2", "d1", "user", "Bob", "bob", 2));
		update(entity("g1", "d1", "group", "staff", "staff", 1));
		assertEquals(2, count("SELECT COUNT(*) FROM iam_active_entity"));
		update("UPDATE iam_domain SET status_id = 2 WHERE id = 'd1'");
		assertEquals(0, count("SELECT COUNT(*) FROM iam_active_entity"));
		update("UPDATE iam_domain SET status_id = 1 WHERE id = 'd1'");
		assertEquals(2, count("SELECT COUNT(*) FROM iam_active_entity"));
	}
}
