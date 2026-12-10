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

import java.io.IOException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import javax.sql.DataSource;

import us.bringardner.parley.iam.UserRegistryUnavailableException;
import us.bringardner.parley.iam.domain.Domain;
import us.bringardner.parley.iam.domain.DomainRegistry;
import us.bringardner.parley.iam.domain.Status;
import us.bringardner.parley.jdbc.schema.InstallReport;

/**
 * The iam2 registry kept in a relational database. Open it once at startup with
 * {@link #open(DataSource, boolean)}: it creates what is missing (or only checks), then lists the
 * active domains, so an unusable database stops the application then and not at the first
 * login (iam2 decisions 35 to 38).
 */
public final class JdbcDomainRegistry implements DomainRegistry {

	private static final System.Logger LOG = System.getLogger(JdbcDomainRegistry.class.getName());

	/** The iterations of a new password value unless the registry is given another count (as the file registry uses for SCRAM). */
	public static final int DEFAULT_SCRAM_ITERATIONS = ScramPassword.DEFAULT_ITERATIONS;
	/** The fewest iterations allowed for a new password value (RFC 7677 section 4). */
	public static final int MIN_SCRAM_ITERATIONS = ScramPassword.DEFAULT_ITERATIONS;

	private final Db db;

	/**
	 * Uses a database whose schema is already made. Most callers want {@link #open(DataSource, boolean)}.
	 *
	 * @param dataSource where the tables are; a connection is taken for each piece of work
	 */
	public JdbcDomainRegistry(DataSource dataSource) {
		this(dataSource, DEFAULT_SCRAM_ITERATIONS);
	}

	/**
	 * @param dataSource where the tables are; a connection is taken for each piece of work
	 * @param scramIterations the iterations of each new password value: more is slower to guess and
	 *            slower for every login; a value already stored keeps its own count. At least
	 *            {@link #MIN_SCRAM_ITERATIONS}
	 * @throws IllegalArgumentException when scramIterations is too small
	 */
	public JdbcDomainRegistry(DataSource dataSource, int scramIterations) {
		if (scramIterations < MIN_SCRAM_ITERATIONS) {
			throw new IllegalArgumentException("A password value needs at least " + MIN_SCRAM_ITERATIONS + " iterations");
		}
		this.db = new Db(Objects.requireNonNull(dataSource, "dataSource"), scramIterations);
	}

	/**
	 * @param dataSource where the tables are
	 * @param upgradeSchema true to create what is missing, false to only check that it is all there
	 * @return a registry that has just listed its active domains
	 * @throws UserRegistryUnavailableException when the database can't be used, or the schema is
	 *             missing and upgradeSchema is false
	 */
	public static JdbcDomainRegistry open(DataSource dataSource, boolean upgradeSchema)
			throws UserRegistryUnavailableException {
		return open(dataSource, upgradeSchema, DEFAULT_SCRAM_ITERATIONS);
	}

	/**
	 * As {@link #open(DataSource, boolean)}, with the iterations of each new password value.
	 *
	 * @param scramIterations at least {@link #MIN_SCRAM_ITERATIONS}
	 * @throws IllegalArgumentException when scramIterations is too small
	 */
	public static JdbcDomainRegistry open(DataSource dataSource, boolean upgradeSchema, int scramIterations)
			throws UserRegistryUnavailableException {
		JdbcDomainRegistry registry = new JdbcDomainRegistry(dataSource, scramIterations);
		registry.db.read(con -> {
			try {
				InstallReport report = IamSchema.install(con, upgradeSchema);
				if (report.isChanged()) {
					LOG.log(System.Logger.Level.INFO, "The user registry schema was changed: {0}", report.getRan());
				}
				return report;
			} catch (IOException e) {
				throw new SQLException("The registry's DDL can't be read: " + e.getMessage(), e);
			}
		});
		registry.getDomains();
		return registry;
	}

	/** @return the database access this registry's domains and {@link JdbcUserRegistry} share */
	Db db() {
		return db;
	}

	@Override
	public List<Domain> getDomains() throws UserRegistryUnavailableException {
		return db.read(con -> {
			List<Domain> ret = new ArrayList<>();
			try (PreparedStatement ps = con.prepareStatement(
					"SELECT id, name, status_id FROM iam_domain WHERE active_key IS NOT NULL ORDER BY active_key");
					ResultSet rs = ps.executeQuery()) {
				while (rs.next()) {
					Status status = db.status(con, rs.getInt(3));
					if (status.isActive()) {
						ret.add(new JdbcDomain(db, rs.getString(1), rs.getString(2), status));
					}
				}
			}
			return ret;
		});
	}

	@Override
	public Optional<Domain> findDomain(String name) throws UserRegistryUnavailableException {
		return db.read(con -> {
			try (PreparedStatement ps = con
					.prepareStatement("SELECT id, name, status_id FROM iam_domain WHERE active_key = ?")) {
				ps.setString(1, Db.key(name));
				try (ResultSet rs = ps.executeQuery()) {
					if (rs.next()) {
						Status status = db.status(con, rs.getInt(3));
						if (status.isActive()) {
							return Optional.<Domain>of(new JdbcDomain(db, rs.getString(1), rs.getString(2), status));
						}
					}
					return Optional.<Domain>empty();
				}
			}
		});
	}
}
