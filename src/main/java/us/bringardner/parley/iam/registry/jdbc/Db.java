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

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;


import us.bringardner.parley.files.jdbcfile.pool.ConnectionPool;
import us.bringardner.parley.iam.UserRegistryUnavailableException;
import us.bringardner.parley.iam.domain.Status;

/**
 * The registry's one way to use the database: a connection for the length of one piece of work,
 * closed before anything else runs, and every SQLException reported as the registry being
 * unavailable (not as a refused login). Also caches the status table, which is small data.
 */
final class Db {

	/** One piece of work on one connection. */
	interface Work<T> {
		T run(Connection con) throws SQLException;
	}

	private final ConnectionPool pool;
	private final Map<Integer, Status> statuses = new ConcurrentHashMap<>();

	private final int scramIterations;

	Db(ConnectionPool pool, int scramIterations) {
		this.pool = pool;
		this.scramIterations = scramIterations;
	}

	/** @return the iterations of each new password value */
	int getScramIterations() {
		return scramIterations;
	}

	/** @return the lower-case key a name is looked up by */
	static String key(String name) {
		return name.toLowerCase(Locale.ROOT);
	}

	<T> T read(Work<T> work) throws UserRegistryUnavailableException {
		try (Connection con = pool.getConnection()) {
			return work.run(con);
		} catch (SQLException e) {
			throw new UserRegistryUnavailableException("The user registry database can't be used: " + e.getMessage(), e);
		}
	}

	/**
	 * Runs work as one transaction: committed when it ends normally, rolled back when it throws.
	 * A step that can't work (IllegalArgumentException) rolls back and is thrown as it is; a
	 * constraint violation, which can only come from a change made at the same moment, is reported
	 * the same way; any other SQLException means the registry is unavailable.
	 */
	<T> T write(Work<T> work) throws UserRegistryUnavailableException {
		try (Connection con = pool.getConnection()) {
			boolean auto = con.getAutoCommit();
			con.setAutoCommit(false);
			try {
				T ret = work.run(con);
				con.commit();
				return ret;
			} catch (SQLException | RuntimeException e) {
				try {
					con.rollback();
				} catch (SQLException again) {
					e.addSuppressed(again);
				}
				throw e;
			} finally {
				try {
					con.setAutoCommit(auto);
				} catch (SQLException ignore) {
					// the connection is closed next
				}
			}
		} catch (SQLException e) {
			String state = e.getSQLState();
			if (state != null && state.startsWith("23")) {
				throw new IllegalArgumentException("The change conflicts with one made at the same time: " + e.getMessage(), e);
			}
			throw new UserRegistryUnavailableException("The user registry database can't be used: " + e.getMessage(), e);
		}
	}

	/** @return the id of the status with this name, as the status table has it */
	int statusId(Connection con, String name) throws SQLException {
		for (Status s : statuses.values()) {
			if (s.getName().equals(name)) {
				return s.getId();
			}
		}
		try (PreparedStatement ps = con.prepareStatement("SELECT id, name, description FROM iam_status")) {
			try (ResultSet rs = ps.executeQuery()) {
				while (rs.next()) {
					statuses.put(rs.getInt(1), new Status(rs.getInt(1), rs.getString(2), rs.getString(3)));
				}
			}
		}
		for (Status s : statuses.values()) {
			if (s.getName().equals(name)) {
				return s.getId();
			}
		}
		throw new SQLException("iam_status has no row named " + name);
	}

	/** @return the status with this id; the table is read again once when the id is new */
	Status status(Connection con, int id) throws SQLException {
		Status s = statuses.get(id);
		if (s == null) {
			try (PreparedStatement ps = con.prepareStatement("SELECT id, name, description FROM iam_status");
					ResultSet rs = ps.executeQuery()) {
				while (rs.next()) {
					statuses.put(rs.getInt(1), new Status(rs.getInt(1), rs.getString(2), rs.getString(3)));
				}
			}
			s = statuses.get(id);
			if (s == null) {
				throw new SQLException("iam_status has no row with id " + id);
			}
		}
		return s;
	}
}
