package io.kestra.plugin.gcp.shared;

import io.kestra.core.models.tasks.Task;

import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.ToString;
import lombok.experimental.SuperBuilder;

/**
 * Only used to build a {@code RunContext} whose logs reach the log queue.
 */
@SuperBuilder
@ToString
@EqualsAndHashCode
@Getter
@NoArgsConstructor
public class NoopTask extends Task {
}
