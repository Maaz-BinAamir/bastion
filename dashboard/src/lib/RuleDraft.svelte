<script>
  let { origin, response, update, cancel, ready } = $props();

  function change(field, value) {
    update({ ...fields, [field]: value });
  }
  let fields = $derived(
    response ?? { ...origin.target, action: "drop", minutes: 60, first: true },
  );
</script>

<section>
  <div class="heading">
    <h2>Response draft</h2>
    <button onclick={cancel}>Discard response</button>
  </div>
  <p>
    Review the scope before applying. The original selection stays fixed for
    impact comparison.
  </p>
  <div class="fields">
    <label>
      Remote IPv4 or subnet<input
        value={fields.remote}
        onchange={(e) => change("remote", e.currentTarget.value)}
      />
    </label>
    <label>
      Direction<select
        value={fields.direction}
        onchange={(e) => change("direction", e.currentTarget.value)}
      >
        <option>inbound</option><option>outbound</option>
      </select>
    </label>
    <label>
      Protocol<select
        value={fields.protocol}
        onchange={(e) => change("protocol", e.currentTarget.value)}
      >
        <option>tcp</option><option>udp</option>
      </select>
    </label>
    <label>
      Port (blank for all)<input
        type="number"
        min="1"
        max="65535"
        value={fields.port}
        onchange={(e) =>
          change(
            "port",
            e.currentTarget.value === "" ? null : e.currentTarget.valueAsNumber,
          )}
      />
    </label>
    <label>
      Action<select
        value={fields.action}
        onchange={(e) => change("action", e.currentTarget.value)}
      >
        <option>drop</option><option>allow</option>
      </select>
    </label>
    <label>
      Duration<select
        value={String(fields.minutes)}
        onchange={(e) => change("minutes", Number(e.currentTarget.value))}
      >
        <option value="15">15 minutes</option><option value="60">
          One hour
        </option><option value="1440">One day</option><option value="0">
          Permanent
        </option>
      </select>
    </label>
    <label>
      <input
        type="checkbox"
        checked={fields.first}
        onchange={(e) => change("first", e.currentTarget.checked)}
      /> Place first
    </label>
  </div>
  {#if !ready}<aside>
      Reload the active policy before creating a new response.
    </aside>{/if}
</section>
