# Exports

**Export** in the menu makes an Excel file or a PDF of what is recorded. Only editors and admins
can use it.

## What goes in

- **What:** everything, one kind such as virtual machines, or what one source reports.
- **Show:** what is in service, what is retired, or both. "In service" also leaves out
  parts that were replaced.
- **Only with these words:** works like the search of a list.
- **The history:** the changes of what is in the file, all of them or between two dates, with a
  time if you like. Without it, the file has none.
- **Everything else too, in a PDF:** see [the PDF](#pdf-a-report-to-keep).

The **Export** button on a list, on the page of an asset or a source, and on **Changes**
opens the same page with that choice filled in. The one on **Changes** gives everything
that changed in some time, also of things that are gone since. It can be limited to one asset, one
kind of change, and one person or source.

Every file says when it was made, by whom, and when each source was last read completely.
Dates and times are in the time zone of the pages, which an admin can change at the top of
every page.

## Excel: everything

An Excel file has all that is recorded about what you chose. There is one sheet per kind with every
field, and one each for parts, links, what is in the racks, cabling, settings of group policies, DNS
records, how computers are set up, every detail and list that sources report, templates,
backup jobs, devices that network discovery found, and changes.

- A list that is too long for one sheet, over a million rows, goes on in the next: **Packages**, then
  **Packages 2**.
- The column **ID** is the same for an asset on every sheet.
- A computer account that is one with its machine is on both of their sheets.
- Columns that nothing has a value for are left out.

## PDF: a report to keep

A PDF is a report to print and put away, for when the systems themselves are gone, or for an insurer
or an auditor. It has a contents page, and:

- physical devices, with model, serial number, IP addresses, location, warranty and main parts
- virtual machines, with their IP addresses and what each runs on
- containers, with the computer, project, image and open ports of each
- networks, storage, racks with what is in them, and cabling
- the firewall and SSH rules of computers
- templates of virtual machines, without those that come with the system
- backup jobs, with their schedules
- the Active Directory domain with its accounts, and who is in its groups of administrators, also by
  way of another group

The first page says what was left out. **Everything else too** adds that: software, services, the
status of ports, addresses seen on them, temperatures, all groups and group policies, what network
discovery found, and every other detail. On the export of one asset it is ticked already, because
the page of an asset has all of that too.

InfraLedger knows the groups of administrators by their security ID, whatever they are called. Until
a domain was read once by this version, it goes by their English names.

When software changed, the history in a PDF gives the numbers, such as "601 added". The names are in
it with **Everything else too**, and always in an Excel file.

## Large files

There is no limit on the size. A small file is downloaded at once. One that takes longer than 15
seconds is made in the background: you can leave the page, and find the file under **Your files** on
the Export page when it is ready.

- Only you can get your files there. Other people cannot, admins included.
- Each is deleted 24 hours after it was made. **Remove** does it sooner, and **Stop** ends one that
  is still being made.
- One file is made at a time, for everyone together. The others wait for their turn. You can have
  five that are not ready yet.
- As a measure: an Excel file with 1.1 million rows, or a PDF of 850 pages, takes about a minute and
  a half and needs up to about 500 MB of memory. A long PDF takes more time, not more memory.

If a file could not be made, the list says so and why.

Letters of nearly all languages are shown in a PDF. Pictographs may be missing.

## Before you share one

- An export is a map of the network. InfraLedger cannot take it back once it is saved.
- It has the user accounts of Active Directory and of computers, and the SSH and sudo settings of
  computers, which viewers do not see on the pages.
- Stored logins are never in it.
- Setting a time after which people are forgotten does not change files made before.
- Text from devices cannot run as a formula in Excel. If you save the sheets as CSV, that
  protection is gone.
- The activity log says who downloaded what.
