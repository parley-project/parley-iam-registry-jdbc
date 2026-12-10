package us.bringardner.parley.iam.registry.jdbc;

import java.io.IOException;
import java.sql.Connection;
import java.sql.SQLException;

import us.bringardner.parley.jdbc.schema.InstallReport;
import us.bringardner.parley.jdbc.schema.SchemaInstaller;

/**
 * The tables, view and starting rows of the user registry, created from <code>generic.ddl</code> (and
 * the script of the database's product, if there is one) in this package. Safe to run again: only what
 * is missing is created.
 */
public final class IamSchema {

	private IamSchema() {
	}

	/**
	 * Create what the registry needs, or check that it is there.
	 * @param con a connection with no transaction open
	 * @param upgrade true to create what is missing (the registry's upgradeSchema setting), false to only check
	 * @return what was done, for the caller to log
	 * @throws SQLException if the database refuses, or if upgrade is false and something is missing
	 * @throws IOException if a script can't be read from the class path
	 */
	public static InstallReport install(Connection con, boolean upgrade) throws SQLException, IOException {
		return SchemaInstaller.forDatabase(con, IamSchema.class).install(con, upgrade);
	}
}
