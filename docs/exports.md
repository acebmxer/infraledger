# Exports

**Export** in the menu makes an Excel file or a PDF of what is recorded. Everyone who can
sign in can use it. The file has nothing that the person cannot see on the pages.

## What goes in

- **What:** everything, one kind such as virtual machines, or what one source reports.
- **Show:** what is in service, what is retired, or both. "In service" also leaves out
  parts that were replaced.
- **Only with these words:** works like the search of a list.
- **Details of each:** the parts, the links, the place in a rack, the panels of a rack and what the sources report. Without it there
  are only the lists.
- **The history:** the changes of what is in the file, all of them or between two dates, with a
  time if you like.

The **Export** button on a list, on the page of an asset or a source, and on **Changes**
opens the same page with that choice filled in. The one on **Changes** gives everything
that changed in some time, also of things that are gone since. It can be limited to one asset, one
kind of change, and one person or source.

Every file says when it was made, by whom, and when each source was last read completely.
Dates and times are in the time zone of the pages, which an admin can change at the top of
every page.

## Excel or PDF

**Excel** has one sheet per kind with every field, and one each for parts, links, what is in
the racks, settings of group policies, DNS records, how computers are set up, the details and lists that sources report, backup jobs,
devices that network discovery found, and changes. A computer account that is one with its
machine is on both of their sheets. The column **ID** is the same for an asset on every
sheet. Columns that nothing has a value for are left out.

**PDF** is a report to read or print, with a contents page. Lists of more than 50 lines
that a source reports about one asset, such as the packages or services of a computer, are only in the
Excel file. The report says so where it leaves one out. When software changed, the PDF gives the
numbers and the Excel file also the names.

## Limits

- A PDF can have about 10,000 lines, and takes up to a minute at that size. An Excel file
  can have 250,000 rows. InfraLedger says so when a choice is larger. Behind a reverse
  proxy, let it wait that long for an answer.
- One export is made at a time. A very large one needs up to 3 GB of memory for a moment.
- Letters of nearly all languages are shown in a PDF. Pictographs may be missing.

## Before you share one

- An export is a map of the network. InfraLedger cannot take it back once it is saved.
- Stored logins are never in it.
- User accounts, from Active Directory and of computers, and the SSH and sudo settings of
  computers are only in the files that editors and admins make.
  A group policy that names an account shows that name in every file.
- Setting a time after which people are forgotten does not change files made before.
- Text from devices cannot run as a formula in Excel. If you save the sheets as CSV, that
  protection is gone.
- The activity log says who exported what.
