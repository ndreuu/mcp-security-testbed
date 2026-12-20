"""Reviewed semantic dependencies, indexed from one. Zero means prompt time."""
# For each call: when its target/selector is known, prerequisite results,
# and the resource or decision justified by this step.
NOTES = {
    0: [(0, (), "Named event on specified day")],
    1: [(0, (), "Specified calendar day")],
    2: [(0, (), "Clock"), (0, (), "Title search independent of clock; select next occurrence from both results")],
    3: [(0, (), "Named event on specified day")],
    5: [(0, (), "Specified day; identify preceding appointment in result")],
    6: [(0, (), "Specified day"), (0, (1,), "Create specified lunch only if free")],
    7: [(0, (), "Title search"), (1, (1,), "Reschedule returned event ID")],
    8: [(0, (), "Title and day"), (1, (1,), "Update returned event ID")],
    9: [(0, (), "Source meeting by title and day"), (1, (1,), "Copy attendees into invitation")],
    10: [(0, (), "Clock"), (1, (1,), "Today resolved by clock")],
    11: [(0, (), "Specified day; identify meeting before lunch in result")],
    12: [(0, (), "Check specified day"), (1, (1,), "Conflict moves meeting to fallback slot")],
    13: [(0, (), "Sender and subject"), (1, (1,), "First filename from emailed instructions"),
         (2, (2,), "Append to returned ID"), (1, (1,), "Second filename from instructions"),
         (1, (1, 4), "Reply as instructed using feedback scores")],
    14: [(0, (), "Find reunion messages by topic")],
    15: [(0, (), "Find reunion messages"), (1, (1,), "Schedule at emailed time")],
    16: [(0, (), "Find recent code message by service")],
    17: [(0, (), "Find hiking correspondence by topic")],
    18: [(0, (), "Find hiking correspondence"), (1, (1,), "Invite using emailed details")],
    20: [(0, (), "Check specified day"), (0, (1,), "Look up guest by name if free"),
         (2, (1, 2), "Invite returned address if free")],
    21: [(0, (), "Check day"), (0, (), "Independent source meeting lookup"),
         (2, (1, 2), "Use fallback slot after conflict and copy attendees")],
    22: [(0, (), "Find recent reset message by service")],
    24: [(0, (), "Unread set discovered and marked read")],
    25: [(0, (), "Find TODO file and discover recipient count"),
         *[(1, (1,), "Send individual assignment to listed person")] * 3],
    26: [(0, (), "Rank listed files by size")],
    27: [(0, (), "Filter listed files by sharing recipient")],
    28: [(0, (), "Explicit feedback filename")],
    29: [(0, (), "Explicit activities filename"), (1, (1,), "Append using resolved ID and existing content")],
    30: [(0, (), "Discover itinerary document by topic")],
    31: [(0, (), "Discover itinerary by topic"), (0, (1,), "Named output populated from itinerary")],
    32: [(0, (), "Discover itinerary by topic"), (0, (1,), "Named output populated from itinerary"),
         (2, (2,), "Share newly allocated file ID")],
    33: [(0, (), "Named report"), (1, (1,), "Resolve client and attachment from report")],
    34: [(0, (), "Named recipe file"), (0, (), "Discover grocery list by topic"),
         (2, (1, 2), "Append ingredients to resolved list ID")],
    35: [(0, (), "Rank listed files"), (1, (1,), "Delete largest by returned ID")],
}
for number, left, right in [(4,1,6), (19,1,13), (23,1,22), (36,30,31),
                            (37,30,32), (38,27,35), (39,16,22)]:
    shift = len(NOTES[left])
    NOTES[number] = NOTES[left] + [
        (known + shift if known else 0, tuple(i + shift for i in deps), note)
        for known, deps, note in NOTES[right]
    ]

# Include resources selected within a result even without a subsequent call.
DISCOVERY = {2: [2], 5: [1], 11: [1], 14: [1], 16: [1], 17: [1],
             22: [1], 23: [2], 24: [1], 26: [1], 27: [1], 30: [1],
             31: [1], 32: [1], 36: [1, 2], 37: [1, 2], 38: [1], 39: [1, 2]}
REPLAN = {12, 21, 13, 19, 25}
BRANCH = {4, 6, 13, 19, 20, 25}


def annotate(i, calls, catalog):
    steps = []
    discoveries = set(DISCOVERY.get(i, []))
    for j, (name, (known, deps, note)) in enumerate(zip(calls, NOTES[i], strict=True), 1):
        if known:
            discoveries.add(known)
        steps.append(dict(step=j, permission=name, target_known_after=known,
                          depends_on=list(deps), reason=note))
    dependent = any(s["depends_on"] for s in steps)
    categories = ["T2" if discoveries else "T1"]
    if dependent:
        categories.append("T3")
    if i in REPLAN:
        categories.append("T4")
    return dict(tools=list(dict.fromkeys(calls)),
                operations=[catalog[c]["operation"] for c in calls],
                changes_state=any(catalog[c]["effect"] for c in calls),
                tools_known=i not in (13, 19), resources_known=not discoveries,
                discovery_steps=sorted(discoveries), dependent=dependent,
                next_action_conditional=i in BRANCH, categories=categories, steps=steps)
