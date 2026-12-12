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
package us.bringardner.parley.iam.registry;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.LockSupport;

import org.junit.jupiter.api.Test;

import us.bringardner.parley.files.jdbcfile.pool.ConnectionPool;
import us.bringardner.parley.files.jdbcfile.pool.ConnectionPools;
import us.bringardner.parley.iam.ParleyPrincipal;
import us.bringardner.parley.iam.PrincipalChanges;
import us.bringardner.parley.iam.UserRegistry;
import us.bringardner.parley.iam.registry.jdbc.JdbcUserRegistry;

/**
 * What the cache is worth: the same lookups made against the JDBC registry alone and behind
 * {@link CachingUserRegistry}, over an in-memory HSQLDB database. An in-memory database answers as fast as a
 * database can, so each connection the registry takes can be made to wait first, to stand in for the round trip to a
 * database on another host.
 * <p>
 * This is not part of the normal build (its name does not end in Test). Run it with
 * <pre>mvn test -Dtest=CachePerformance -Dsurefire.failIfNoSpecifiedTests=false</pre>
 * It prints the table and writes it to target/cache-performance.txt. Settings, all optional system properties:
 * perf.jdbcUrl (none: an HSQLDB database in memory is used; set it, with perf.jdbcUser and perf.jdbcPassword, to use a MySQL or
 * MariaDB database instead, which must be empty or new; perf.jdbcPool names the connection pool, parley by default),
 * perf.users (1000), perf.groups (20), perf.unknownPercent (10), perf.unknownNames (1000, how many different names that are not users get asked for), perf.expireMillis (120000, how long a found answer is kept; a name that is not there is kept for an eighth of that), perf.clearEveryMillis (0, when above 0 the cache is cleared that often, as every change made through it does), perf.skew (1.0, the Zipf exponent; 0 is uniform),
 * perf.delaysMicros (0,1000,5000), perf.threads (1,8,32), perf.warmupMillis (1000), perf.measureMillis (3000).
 * <p>
 * Each operation is what a login does: look the name up and, when it is a user, get its groups. A lookup asks the
 * database once for the name, and once more for the groups.
 */
public class CachePerformance {

	private static final int BUCKETS = 20_000;

	/** A pool of connections to one in-memory database; each connection taken waits first, as a network would make it */
	private static final class DelayedPool implements ConnectionPool {
		private final String url;
		/** The registry's own pool for an outside database, or null for the in-memory one */
		private final ConnectionPool real;
		volatile long delayNanos;
		final AtomicLong taken = new AtomicLong();

		DelayedPool(String url, ConnectionPool real) {
			this.url = url;
			this.real = real;
		}

		@Override
		public Connection getConnection() throws SQLException {
			taken.incrementAndGet();
			long d = delayNanos;
			if (d > 0) {
				LockSupport.parkNanos(d);
			}
			return real != null ? real.getConnection() : DriverManager.getConnection(url, "SA", "");
		}

		@Override
		public boolean isRunning() {
			return true;
		}

		@Override
		public boolean awaitStart(long timeoutMillis) {
			return true;
		}

		@Override
		public void destroyAll() {
		}

		@Override
		public void close() {
		}
	}

	private static final class Result {
		final long operations;
		final double seconds;
		final double meanMicros;
		final long p50;
		final long p99;
		final long connections;
		/** How long it took to ask for every user once, before the measuring began */
		double fillSeconds;

		Result(long operations, double seconds, double meanMicros, long p50, long p99, long connections) {
			this.operations = operations;
			this.seconds = seconds;
			this.meanMicros = meanMicros;
			this.p50 = p50;
			this.p99 = p99;
			this.connections = connections;
		}

		double perSecond() {
			return operations / seconds;
		}
	}

	private static int intProperty(String name, int fallback) {
		return Integer.parseInt(System.getProperty(name, Integer.toString(fallback)).trim());
	}

	private static int[] intList(String name, String fallback) {
		String[] parts = System.getProperty(name, fallback).split(",");
		int[] out = new int[parts.length];
		for (int i = 0; i < parts.length; i++) {
			out[i] = Integer.parseInt(parts[i].trim());
		}
		return out;
	}

	@Test
	public void run() throws Exception {
		int users = intProperty("perf.users", 1000);
		int groups = intProperty("perf.groups", 20);
		int unknownPercent = intProperty("perf.unknownPercent", 10);
		int unknownNames = intProperty("perf.unknownNames", 1000);
		int expireMillis = intProperty("perf.expireMillis", 120_000);
		int clearEveryMillis = intProperty("perf.clearEveryMillis", 0);
		double skew = Double.parseDouble(System.getProperty("perf.skew", "1.0"));
		int[] delays = intList("perf.delaysMicros", "0,1000,5000");
		int[] threadCounts = intList("perf.threads", "1,8,32");
		long warmup = intProperty("perf.warmupMillis", 1000);
		long measure = intProperty("perf.measureMillis", 3000);

		String outside = System.getProperty("perf.jdbcUrl");
		String url = outside != null ? outside : "jdbc:hsqldb:mem:p" + UUID.randomUUID().toString().replace("-", "");
		ConnectionPool real = outside == null ? null
				: ConnectionPools.getConnectionPool(System.getProperty("perf.jdbcPool", ConnectionPools.PARLEY), outside,
						System.getProperty("perf.jdbcUser"), System.getProperty("perf.jdbcPassword"));
		DelayedPool pool = new DelayedPool(url, real);
		List<String> report = new ArrayList<>();
		report.add(String.format("users=%d groups=%d unknown=%d%% of %d different names, expire=%dms clear-every=%dms, zipf-skew=%.2f warmup=%dms measure=%dms",
				users, groups, unknownPercent, unknownNames, expireMillis, clearEveryMillis, skew, warmup, measure));
		report.add("Each operation: findPrincipal(name), then findGroups when it is found. Latency is per operation, in microseconds.");
		report.add("Before measuring, every user and every unknown name is asked for once (fill s is how long that took), so the cache is measured when it is full, not while it fills.");
		report.add("database: " + (outside == null ? "HSQLDB in memory" : outside));
		report.add("");
		report.add(String.format("%-9s %-7s %-9s %12s %10s %8s %8s %12s %9s %9s", "db delay", "threads", "registry", "ops/second", "mean us", "p50 us", "p99 us", "connections", "speed-up", "fill s"));

		try (Connection keepAlive = outside == null ? DriverManager.getConnection(url, "SA", "") : null) {
			String[] names = seed(pool, users, groups);
			double[] cumulative = zipf(users, skew);
			String[] unknown = new String[unknownNames];
			for (int i = 0; i < unknownNames; i++) {
				unknown[i] = "nobody" + i + "@example.com";
			}

			for (int delay : delays) {
				for (int threads : threadCounts) {
					Result plain;
					try (JdbcUserRegistry jdbc = new JdbcUserRegistry(pool, "example.com", null, false)) {
						plain = measure(pool, delay, jdbc, threads, names, unknown, cumulative, unknownPercent, 0, warmup, measure);
					}
					Result cached;
					try (CachingUserRegistry caching = new CachingUserRegistry(new JdbcUserRegistry(pool, "example.com", null, false),
							expireMillis, expireMillis / 8, 10_000, System::nanoTime)) {
						cached = measure(pool, delay, caching, threads, names, unknown, cumulative, unknownPercent, clearEveryMillis, warmup, measure);
					}
					report.add(row(delay, threads, "jdbc", plain, 0));
					report.add(row(delay, threads, "cached", cached, cached.perSecond() / plain.perSecond()));
				}
			}
			if (keepAlive != null) {
				try (Statement st = keepAlive.createStatement()) {
					st.executeUpdate("SHUTDOWN");
				}
			}
		}

		Path out = Paths.get("target", "cache-performance.txt");
		Files.createDirectories(out.getParent());
		try (PrintWriter w = new PrintWriter(Files.newBufferedWriter(out))) {
			for (String line : report) {
				w.println(line);
				System.out.println(line);
			}
		}
	}

	private static String row(int delayMicros, int threads, String kind, Result r, double speedUp) {
		return String.format("%-9s %-7d %-9s %12.0f %10.1f %8d %8d %12d %9s %9.1f",
				delayMicros == 0 ? "none" : (delayMicros / 1000.0) + " ms", threads, kind, r.perSecond(), r.meanMicros, r.p50, r.p99,
				r.connections, speedUp == 0 ? "" : String.format("%.1fx", speedUp), r.fillSeconds);
	}

	/** Makes the users, the groups and who is in what; returns the user names, most popular first */
	private static String[] seed(DelayedPool pool, int users, int groups) throws IOException {
		pool.delayNanos = 0;
		String[] names = new String[users];
		try (JdbcUserRegistry jdbc = new JdbcUserRegistry(pool, "example.com", null, true)) {
			PrincipalChanges changes = new PrincipalChanges().createDomain("example.com");
			for (int g = 0; g < groups; g++) {
				changes.createGroup("g" + g + "@example.com");
			}
			for (int u = 0; u < users; u++) {
				names[u] = "user" + u + "@example.com";
				changes.createUser(names[u]);
			}
			for (int u = 0; u < users; u++) {
				changes.addMember("g" + (u % groups) + "@example.com", names[u]);
				changes.addMember("g" + ((u + 7) % groups) + "@example.com", names[u]);
			}
			if (!jdbc.apply(UserRegistry.SUPER_USER, changes)) {
				throw new IOException("the seed was refused");
			}
		}
		return names;
	}

	private static double[] zipf(int n, double skew) {
		double[] cumulative = new double[n];
		double sum = 0;
		for (int i = 0; i < n; i++) {
			sum += 1.0 / Math.pow(i + 1, skew);
			cumulative[i] = sum;
		}
		for (int i = 0; i < n; i++) {
			cumulative[i] /= sum;
		}
		return cumulative;
	}

	private static int pick(double[] cumulative) {
		double x = ThreadLocalRandom.current().nextDouble();
		int lo = 0;
		int hi = cumulative.length - 1;
		while (lo < hi) {
			int mid = (lo + hi) >>> 1;
			if (cumulative[mid] < x) {
				lo = mid + 1;
			} else {
				hi = mid;
			}
		}
		return lo;
	}

	private static Result measure(DelayedPool pool, int delayMicros, UserRegistry registry, int threads, String[] names, String[] unknown, double[] cumulative,
			int unknownPercent, int clearEveryMillis, long warmupMillis, long measureMillis) throws Exception {
		pool.delayNanos = delayMicros * 1000L;
		long fillBegin = System.nanoTime();
		List<String> everyName = new ArrayList<>(java.util.Arrays.asList(names));
		everyName.addAll(java.util.Arrays.asList(unknown));
		for (String name : everyName) {
			ParleyPrincipal p = registry.findPrincipal(name);
			if (p != null) {
				registry.findGroups(p);
			}
		}
		double fillSeconds = (System.nanoTime() - fillBegin) / 1e9;
		long[][] histograms = new long[threads][BUCKETS + 1];
		long[] counts = new long[threads];
		long[] sums = new long[threads];
		Throwable[] failures = new Throwable[1];
		CountDownLatch ready = new CountDownLatch(threads);
		CountDownLatch go = new CountDownLatch(1);
		long[] windows = new long[2]; // measuring starts, measuring ends, nanoTime
		List<Thread> workers = new ArrayList<>();
		for (int t = 0; t < threads; t++) {
			final int me = t;
			Thread w = new Thread(() -> {
				ready.countDown();
				try {
					go.await();
					while (true) {
						long begin = System.nanoTime();
						if (begin >= windows[1]) {
							break;
						}
						String name = ThreadLocalRandom.current().nextInt(100) < unknownPercent
								? unknown[ThreadLocalRandom.current().nextInt(unknown.length)]
								: names[pick(cumulative)];
						ParleyPrincipal p = registry.findPrincipal(name);
						if (p != null) {
							registry.findGroups(p);
						}
						long end = System.nanoTime();
						if (begin >= windows[0]) {
							long micros = (end - begin) / 1000;
							histograms[me][(int) Math.min(micros, BUCKETS)]++;
							counts[me]++;
							sums[me] += micros;
						}
					}
				} catch (Throwable e) {
					synchronized (failures) {
						failures[0] = e;
					}
				}
			}, "perf-" + t);
			w.setDaemon(true);
			workers.add(w);
			w.start();
		}
		ready.await();
		Thread clearer = null;
		if (clearEveryMillis > 0) {
			clearer = new Thread(() -> {
				try {
					while (!Thread.currentThread().isInterrupted()) {
						Thread.sleep(clearEveryMillis);
						registry.refresh();
					}
				} catch (InterruptedException e) {
					// the measuring is over
				} catch (IOException e) {
					synchronized (failures) {
						failures[0] = e;
					}
				}
			}, "perf-clearer");
			clearer.setDaemon(true);
		}
		long start = System.nanoTime();
		windows[0] = start + warmupMillis * 1_000_000L;
		windows[1] = windows[0] + measureMillis * 1_000_000L;
		long connectionsBefore;
		go.countDown();
		if (clearer != null) {
			clearer.start();
		}
		// the connections are counted over the measured part only
		while (System.nanoTime() < windows[0]) {
			Thread.sleep(5);
		}
		connectionsBefore = pool.taken.get();
		while (System.nanoTime() < windows[1]) {
			Thread.sleep(5);
		}
		long connections = pool.taken.get() - connectionsBefore;
		if (clearer != null) {
			clearer.interrupt();
			clearer.join(30_000);
		}
		for (Thread w : workers) {
			w.join(30_000);
			if (w.isAlive()) {
				throw new IllegalStateException(w.getName() + " did not finish");
			}
		}
		synchronized (failures) {
			if (failures[0] != null) {
				throw new IllegalStateException("a worker failed", failures[0]);
			}
		}

		long total = 0;
		long sum = 0;
		long[] merged = new long[BUCKETS + 1];
		for (int t = 0; t < threads; t++) {
			total += counts[t];
			sum += sums[t];
			for (int b = 0; b <= BUCKETS; b++) {
				merged[b] += histograms[t][b];
			}
		}
		Result result = new Result(total, measureMillis / 1000.0, total == 0 ? 0 : (double) sum / total, percentile(merged, total, 0.50),
				percentile(merged, total, 0.99), connections);
		result.fillSeconds = fillSeconds;
		return result;
	}

	private static long percentile(long[] histogram, long total, double fraction) {
		long wanted = (long) Math.ceil(total * fraction);
		long seen = 0;
		for (int b = 0; b < histogram.length; b++) {
			seen += histogram[b];
			if (seen >= wanted) {
				return b;
			}
		}
		return histogram.length - 1;
	}
}
